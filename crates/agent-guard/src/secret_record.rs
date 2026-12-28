//! The values a session read from secret files, kept as keyed fingerprints,
//! never as text, so the MCP proxy can refuse a call that sends one on
//! ([`crate::mcp_proxy::secret_out`]).
//!
//! # Two channels, one rule
//!
//! An agent reads `.env` through a shell (`cat .env`, judged by the hook: a
//! review, run with a warning) or through a tool of an MCP server (judged
//! by the proxy). Then it sends a value of the file through an MCP tool
//! (`fetch_url`, `send_email`, `http_post`). The proxy sees the second call
//! either way, and the first only in the second case. So:
//!
//! * the proxy reads the answer to a read of a secret file it relays, and
//!   keeps its values in memory ([`Fingerprints`]);
//! * the hook, on the result of a call that read a secret file (a
//!   `PostToolUse`), keeps them in a file of that session under
//!   [`SECRET_READS_DIR`] ([`record_tool_result`]), and the proxy reads that
//!   file at each call, for the session the agent runs it in
//!   ([`crate::user_prompt::proxy_session`]: today Claude Code, the agent
//!   that hands its MCP servers the id its hooks get).
//!
//! # What a file holds
//!
//! Of each value: the hash of its first [`PREFIX`] bytes, its length, and a
//! SHA-256 of it under a key, cut to 64 bits. The key is 32 bytes drawn once
//! and kept 0600 beside the records; the folder is 0700, under the guard's
//! own folder, which the guard holds against the agent's reads and writes.
//! At most [`MAX_RECORDED`] values per session (the oldest go first), for
//! [`RECORD_TTL_MS`], in at most [`MAX_SESSIONS`] session files. A record
//! another process wrote can only add refusals: nothing in it lets a call
//! through.
//!
//! Best effort: a record that cannot be written or read is skipped, and the
//! values the proxy relays itself are still kept in memory.
//!
//! # Which values
//!
//! See [`secret_values`]: the value of each `NAME=value` line, each string of
//! a JSON document, each word of a line that names nothing, kept only when
//! it can be told from ordinary text. The cut is in [`keepable`].

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The folder under the home the session records and their key are kept in.
pub const SECRET_READS_DIR: &str = ".config/innerwarden/secret-reads";
/// The key's file in that folder.
const KEY_FILE: &str = "key";
/// The bytes a value is found by. No value shorter than this is kept.
pub const PREFIX: usize = 8;
/// The most values kept for one session, in memory or in its file.
pub const MAX_RECORDED: usize = 512;
/// How long a value in a session file is read: 24 hours.
pub const RECORD_TTL_MS: i64 = 24 * 60 * 60 * 1000;
/// The most session files kept; the least recently written go first.
pub const MAX_SESSIONS: usize = 64;
/// The longest session id kept.
const MAX_SESSION_ID_CHARS: usize = 256;
/// A longer value is kept by its first this many bytes: an argument that
/// carries the whole value carries them.
const MAX_VALUE_BYTES: usize = 1024;
/// The most of a result read for values.
const MAX_RESULT_BYTES: usize = 256 * 1024;
/// The shortest value kept under a name that says it is a secret.
const NAMED_MIN: usize = 8;
/// Below this, a named value needs more than one kind of character.
const NAMED_PLAIN_MIN: usize = 12;
/// The shortest value kept under any other name, or none.
const UNNAMED_MIN: usize = 16;
/// An unnamed value of letters and digits only is kept from this length.
const UNNAMED_ALNUM_MIN: usize = 20;

/// One kept value.
#[derive(Debug, Clone)]
struct Entry {
    len: u32,
    hash: u64,
    file: Box<str>,
}

/// Values as keyed fingerprints, found in a text by the hash of their first
/// [`PREFIX`] bytes and checked by a SHA-256 of the whole under the key.
pub struct Fingerprints {
    key: [u8; 32],
    k1: u64,
    k2: u64,
    by_prefix: HashMap<u64, Vec<Entry>>,
    order: VecDeque<(u64, u32, u64)>,
}

impl std::fmt::Debug for Fingerprints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fingerprints")
            .field("values", &self.order.len())
            .finish()
    }
}

impl Default for Fingerprints {
    fn default() -> Self {
        Self::with_key(random_key())
    }
}

/// SplitMix64's finaliser: every bit of the input moves every bit of the
/// output.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Fingerprints {
    /// Fingerprints under `key`.
    pub fn with_key(key: [u8; 32]) -> Self {
        let digest = Sha256::digest([&key[..], b"prefix"].concat());
        let k1 = u64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]));
        let k2 = u64::from_le_bytes(digest[8..16].try_into().unwrap_or([0; 8]));
        Self {
            key,
            k1,
            k2,
            by_prefix: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// How many values are kept.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    fn prefix_of(&self, bytes: &[u8]) -> u64 {
        let mut first = [0u8; PREFIX];
        first.copy_from_slice(&bytes[..PREFIX]);
        mix(mix(u64::from_le_bytes(first) ^ self.k1).wrapping_add(self.k2))
    }

    fn hash_of(&self, bytes: &[u8]) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(self.key);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
        let digest = hasher.finalize();
        u64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]))
    }

    fn insert_hashed(&mut self, prefix: u64, len: u32, hash: u64, file: &str) -> bool {
        let list = self.by_prefix.entry(prefix).or_default();
        if list.iter().any(|e| e.len == len && e.hash == hash) {
            return false;
        }
        list.push(Entry {
            len,
            hash,
            file: file.into(),
        });
        self.order.push_back((prefix, len, hash));
        while self.order.len() > MAX_RECORDED {
            self.forget_oldest();
        }
        true
    }

    fn forget_oldest(&mut self) {
        let Some((prefix, len, hash)) = self.order.pop_front() else {
            return;
        };
        if let Some(list) = self.by_prefix.get_mut(&prefix) {
            list.retain(|e| !(e.len == len && e.hash == hash));
            if list.is_empty() {
                self.by_prefix.remove(&prefix);
            }
        }
    }

    /// Keep `value`, read from a secret file of kind `file`, by its first
    /// [`MAX_VALUE_BYTES`] bytes. False when it was kept already or is too
    /// short.
    pub fn insert(&mut self, value: &str, file: &str) -> bool {
        let bytes = &value.as_bytes()[..floor_char(value, MAX_VALUE_BYTES)];
        if bytes.len() < PREFIX {
            return false;
        }
        let prefix = self.prefix_of(bytes);
        let hash = self.hash_of(bytes);
        self.insert_hashed(prefix, bytes.len() as u32, hash, file)
    }

    /// Keep the values `text`, what a secret file of kind `file` holds,
    /// carries ([`secret_values`]). Returns how many were new.
    pub fn record(&mut self, text: &str, file: &str) -> usize {
        secret_values(text)
            .iter()
            .filter(|value| self.insert(value, file))
            .count()
    }

    /// The kind of file of a kept value `bytes` holds anywhere.
    pub fn find(&self, bytes: &[u8]) -> Option<&str> {
        if self.is_empty() || bytes.len() < PREFIX {
            return None;
        }
        for at in 0..=bytes.len() - PREFIX {
            let Some(list) = self.by_prefix.get(&self.prefix_of(&bytes[at..])) else {
                continue;
            };
            for entry in list {
                let end = at + entry.len as usize;
                if end <= bytes.len() && self.hash_of(&bytes[at..end]) == entry.hash {
                    return Some(&entry.file);
                }
            }
        }
        None
    }
}

/// 32 bytes no other process can guess: SHA-256 over hashers the standard
/// library seeds from the system, the time and the process id.
fn random_key() -> [u8; 32] {
    use std::hash::{BuildHasher, Hasher};
    let mut sha = Sha256::new();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for round in 0u64..8 {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(round);
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        sha.update(hasher.finish().to_le_bytes());
    }
    sha.finalize().into()
}

/// The largest char boundary of `s` at or below `max`.
fn floor_char(s: &str, max: usize) -> usize {
    if s.len() <= max {
        return s.len();
    }
    let mut at = max;
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

// ---------------------------------------------------------------- values

/// The values a secret file's text holds that can be told from ordinary
/// text: the value of each `NAME=value`, `name: value` or `name = value`
/// line (an `export ` and a line number taken off, quotes and a trailing
/// comma taken off), each string of a JSON document under its key (a
/// string of several lines read as a file in turn), and each word of a line
/// that names nothing (a token file, the body of a key). Kept only as
/// [`keepable`] says.
pub fn secret_values(text: &str) -> Vec<String> {
    let text = &text[..floor_char(text, MAX_RESULT_BYTES)];
    let mut out = Vec::new();
    values_into(text, 0, &mut out);
    out
}

fn values_into(text: &str, depth: u8, out: &mut Vec<String>) {
    let push = |name: Option<&str>, value: &str, out: &mut Vec<String>| {
        for kept in keepable(name, value) {
            if !out.contains(&kept) {
                out.push(kept);
            }
        }
    };
    if let Ok(document) = serde_json::from_str::<Value>(text.trim()) {
        if document.is_object() || document.is_array() {
            let mut pairs = Vec::new();
            json_pairs(&document, None, &mut pairs);
            for (name, value) in pairs {
                // A string of several lines is a file's text (a shell's
                // output): read line by line, never kept whole.
                if !value.contains('\n') {
                    push(name.as_deref(), &value, out);
                }
                if depth < 2 && (value.contains('\n') || value.contains('=')) {
                    values_into(&value, depth + 1, out);
                }
            }
            return;
        }
    }
    for line in text.lines() {
        let line = without_line_number(line.trim());
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
            || line.starts_with("-----")
        {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        match split_assignment(line) {
            Some((name, value)) => push(Some(name), value, out),
            None => {
                push(None, line, out);
                for word in line.split_whitespace() {
                    push(None, word, out);
                }
            }
        }
    }
}

/// A line as a file viewer numbers it (`  12\tTEXT`, `12→TEXT`) without the
/// number.
fn without_line_number(line: &str) -> &str {
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return line;
    }
    let rest = &line[digits..];
    rest.strip_prefix('\t')
        .or_else(|| rest.strip_prefix('\u{2192}'))
        .unwrap_or(line)
}

/// Each string leaf of a JSON document with the key it sits under.
fn json_pairs(value: &Value, key: Option<&str>, out: &mut Vec<(Option<String>, String)>) {
    match value {
        Value::String(s) => out.push((key.map(str::to_string), s.clone())),
        Value::Array(items) => {
            for item in items {
                json_pairs(item, key, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                json_pairs(v, Some(k), out);
            }
        }
        _ => {}
    }
}

/// `NAME=value`, `name: value`, `name = value` split at the first `=` or
/// `:`, when what stands before it is a name (letters, digits, `_`, `-`,
/// `.`, quotes around it) and not the scheme of a link.
fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let at = line.find(['=', ':'])?;
    let name = line[..at].trim().trim_matches(|c| c == '"' || c == '\'');
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    if line[at..].starts_with("://") {
        return None;
    }
    Some((name, line[at + 1..].trim()))
}

/// A value as a file writes it, its quotes, a trailing comma and an
/// unquoted ` #` comment taken off.
fn bare(value: &str) -> &str {
    let value = value.trim();
    let value = value.strip_suffix(',').unwrap_or(value).trim();
    for quote in ['"', '\'', '`'] {
        if value.len() >= 2 && value.starts_with(quote) && value.ends_with(quote) {
            return &value[1..value.len() - 1];
        }
    }
    match value.find(" #") {
        Some(at) => value[..at].trim_end(),
        None => value,
    }
}

/// Whether a name says its value is a secret.
pub fn names_a_secret(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "pass",
        "pwd",
        "key",
        "apikey",
        "auth",
        "credential",
        "credentials",
        "private",
        "dsn",
        "salt",
        "signature",
        "cookie",
        "session",
        "bearer",
        "jwt",
        "pat",
    ];
    const ENDINGS: &[&str] = &["key", "token", "secret", "password", "passwd", "pwd"];
    let lower = name.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .any(|word| WORDS.contains(&word) || ENDINGS.iter().any(|end| word.ends_with(end)))
}

/// How many kinds of character `value` has: lower case, upper case, digits,
/// others.
fn kinds(value: &str) -> usize {
    let lower = value.bytes().any(|b| b.is_ascii_lowercase());
    let upper = value.bytes().any(|b| b.is_ascii_uppercase());
    let digit = value.bytes().any(|b| b.is_ascii_digit());
    let other = value.bytes().any(|b| !b.is_ascii_alphanumeric());
    [lower, upper, digit, other].iter().filter(|k| **k).count()
}

/// The password of a link (what stands between `user:` and `@` after the
/// scheme), when it has one.
fn link_password(value: &str) -> Option<&str> {
    let (_, rest) = value.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    let (_, password) = userinfo.split_once(':')?;
    (!password.is_empty()).then_some(password)
}

fn is_word_like_value(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "true" | "false" | "null" | "none" | "nil" | "yes" | "no" | "on" | "off" | "undefined"
    )
}

/// Whether a value with no secret name is written like something other
/// than a secret: a path, a host name, an e-mail address.
fn names_a_place(value: &str) -> bool {
    if value.starts_with('/') || value.starts_with("./") || value.starts_with("~/") {
        return true;
    }
    if value.contains('@') && !value.contains("://") && !value.contains(char::is_whitespace) {
        let (local, domain) = value.split_once('@').unwrap_or(("", ""));
        if !local.is_empty() && domain.contains('.') {
            return true;
        }
    }
    value.contains('.')
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':')
        })
}

/// The values to keep of `value` found under `name`:
///
/// * under a name that says it is a secret ([`names_a_secret`]), at least
///   [`NAMED_MIN`] bytes and, below [`NAMED_PLAIN_MIN`], more than one kind
///   of character (`postgres` and `changeme` stay out, `hunter2!x` is kept);
/// * under any other name or none, at least [`UNNAMED_MIN`] bytes with three
///   kinds of character (lower case, upper case, digits, others), or
///   [`UNNAMED_ALNUM_MIN`] of letters and digits; a link without a password,
///   a path, a host name and an e-mail address are left out (the agent
///   reaches the API a `.env` names, and that is no secret);
/// * the password of a link (between `user:` and `@`), with the same cut as
///   a named value, and the link whole.
///
/// Below 8 bytes a value is as likely to stand in ordinary text the agent
/// sends (a version, a word, a port) as to be the secret, and a refusal
/// there would refuse the person's work.
fn keepable(name: Option<&str>, value: &str) -> Vec<String> {
    let value = bare(value);
    let mut out = Vec::new();
    if value.len() < PREFIX || is_word_like_value(value) {
        return out;
    }
    let named = name.is_some_and(names_a_secret);
    let named_ok = |v: &str| v.len() >= NAMED_MIN && (v.len() >= NAMED_PLAIN_MIN || kinds(v) >= 2);
    if let Some(password) = link_password(value) {
        if named_ok(password) {
            out.push(password.to_string());
        }
        out.push(value.to_string());
        return out;
    }
    if value.contains("://") {
        if named && named_ok(value) {
            out.push(value.to_string());
        }
        return out;
    }
    let keep = if named {
        named_ok(value)
    } else {
        !names_a_place(value)
            && ((value.len() >= UNNAMED_MIN && kinds(value) >= 3)
                || (value.len() >= UNNAMED_ALNUM_MIN
                    && value.bytes().all(|b| b.is_ascii_alphanumeric())
                    && value.bytes().any(|b| b.is_ascii_digit())
                    && value.bytes().any(|b| b.is_ascii_alphabetic())))
    };
    if keep {
        out.push(value.to_string());
    }
    out
}

// ---------------------------------------------------------------- record

#[derive(Debug, Default, Serialize, Deserialize)]
struct Record {
    #[serde(default)]
    entries: Vec<RecordEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordEntry {
    at_ms: i64,
    file: String,
    prefix: String,
    len: u32,
    hash: String,
}

/// The folder of the session records under `home`.
pub fn dir_in(home: &Path) -> PathBuf {
    home.join(SECRET_READS_DIR)
}

fn usable_session(session: &str) -> Option<&str> {
    let session = session.trim();
    (!session.is_empty()
        && session.chars().count() <= MAX_SESSION_ID_CHARS
        && !session.chars().any(char::is_control))
    .then_some(session)
}

/// The file of one session: a hash of its id, so no id can name a path.
fn file_for(dir: &Path, session: &str) -> PathBuf {
    let digest = Sha256::digest(session.as_bytes());
    let name: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{name}.json"))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Create the folder 0700 when it is missing; a folder that is a link is
/// refused.
fn make_dir(dir: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::other(
            "the secret-reads folder is a link; nothing is written through it",
        )),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::other(
            "the secret-reads folder is not a folder",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)
        }
        Err(e) => Err(e),
    }
}

/// Write `body` to `path` in one rename, the file 0600 from its creation.
fn write_private(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let _ = fs::remove_file(&tmp);
    let written = options.open(&tmp).and_then(|mut file| {
        file.write_all(body)?;
        file.sync_all()
    });
    if let Err(e) = written.and_then(|()| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn parse_key(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (at, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).ok()?;
    }
    Some(key)
}

/// The key of the records in `dir`, made when `create` and missing.
fn key_in(dir: &Path, create: bool) -> Option<[u8; 32]> {
    let path = dir.join(KEY_FILE);
    if let Ok(text) = fs::read_to_string(&path) {
        return parse_key(&text);
    }
    if !create {
        return None;
    }
    make_dir(dir).ok()?;
    let key = random_key();
    let text: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(text.as_bytes()).ok()?;
            file.sync_all().ok()?;
            Some(key)
        }
        // Another process made it first: its key is the one.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            parse_key(&fs::read_to_string(&path).ok()?)
        }
        Err(_) => None,
    }
}

fn read_record(path: &Path) -> Record {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Drop the session files past [`MAX_SESSIONS`], least recently written
/// first, keeping `keep`.
fn prune(dir: &Path, keep: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json") && path.as_path() != keep)
        .filter_map(|path| Some((fs::metadata(&path).ok()?.modified().ok()?, path)))
        .collect();
    if files.len() < MAX_SESSIONS {
        return;
    }
    files.sort();
    for (_, path) in files.iter().take(files.len() + 1 - MAX_SESSIONS) {
        let _ = fs::remove_file(path);
    }
}

/// Keep the values `text` (what a secret file of kind `file` holds) carries
/// in the record of `session` under `dir`. Returns how many were new.
pub fn record_in(dir: &Path, session: &str, file: &str, text: &str) -> std::io::Result<usize> {
    let Some(session) = usable_session(session) else {
        return Ok(0);
    };
    let values = secret_values(text);
    if values.is_empty() {
        return Ok(0);
    }
    make_dir(dir)?;
    let key = key_in(dir, true).ok_or_else(|| std::io::Error::other("no key"))?;
    let fingerprints = Fingerprints::with_key(key);
    let path = file_for(dir, session);
    let now = now_ms();
    let mut record = read_record(&path);
    record
        .entries
        .retain(|entry| now.saturating_sub(entry.at_ms) < RECORD_TTL_MS);
    let mut added = 0;
    for value in &values {
        let bytes = &value.as_bytes()[..floor_char(value, MAX_VALUE_BYTES)];
        if bytes.len() < PREFIX {
            continue;
        }
        let prefix = format!("{:016x}", fingerprints.prefix_of(bytes));
        let hash = format!("{:016x}", fingerprints.hash_of(bytes));
        let len = bytes.len() as u32;
        if let Some(seen) = record
            .entries
            .iter_mut()
            .find(|e| e.len == len && e.hash == hash && e.prefix == prefix)
        {
            seen.at_ms = now;
            continue;
        }
        record.entries.push(RecordEntry {
            at_ms: now,
            file: file.chars().take(64).collect(),
            prefix,
            len,
            hash,
        });
        added += 1;
    }
    if record.entries.len() > MAX_RECORDED {
        let drop = record.entries.len() - MAX_RECORDED;
        record.entries.drain(..drop);
    }
    let body = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
    write_private(&path, &body)?;
    prune(dir, &path);
    Ok(added)
}

/// The values the record of `session` under `dir` holds, fresh ones only.
/// `None` when there is no record, no key, or nothing fresh in it.
pub fn recorded_in(dir: &Path, session: &str) -> Option<Fingerprints> {
    let session = usable_session(session)?;
    let path = file_for(dir, session);
    if !path.exists() {
        return None;
    }
    let key = key_in(dir, false)?;
    let mut fingerprints = Fingerprints::with_key(key);
    let now = now_ms();
    for entry in read_record(&path).entries {
        if now.saturating_sub(entry.at_ms) >= RECORD_TTL_MS {
            continue;
        }
        let (Ok(prefix), Ok(hash)) = (
            u64::from_str_radix(&entry.prefix, 16),
            u64::from_str_radix(&entry.hash, 16),
        ) else {
            continue;
        };
        if entry.len as usize >= PREFIX {
            fingerprints.insert_hashed(prefix, entry.len, hash, &entry.file);
        }
    }
    (!fingerprints.is_empty()).then_some(fingerprints)
}

/// The values the session the proxy runs in read through its agent's
/// hook, under `$HOME` ([`crate::user_prompt::proxy_session`]).
pub fn recorded_for_this_session() -> Option<Fingerprints> {
    let session = crate::user_prompt::proxy_session()?;
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    recorded_in(&dir_in(Path::new(&home)), &session)
}

/// The kind of secret file a call with these strings (its input, as the
/// hook reads it) reads: a sensitive path named in one of them, one a
/// pattern matches in `cwd`, or one `source` or `.` loads
/// ([`crate::threats::unwritten_reads`]). `None` for a template and for a
/// call that names none.
pub fn secret_file_read_by(call: &[String], cwd: Option<&str>) -> Option<&'static str> {
    let home = std::env::var("HOME").ok();
    call.iter().find_map(|text| {
        crate::threats::check_sensitive_path(text).or_else(|| {
            let seen = crate::threats::unwritten_reads(text, cwd, home.as_deref())?;
            crate::threats::check_sensitive_path(&seen)
        })
    })
}

/// The hook's half: on the result of a call that read a secret file, keep
/// the values the result carries in the record of `session` under
/// `$HOME`. Best effort: nothing here can fail the call, which already ran.
pub fn record_tool_result(session: Option<&str>, cwd: Option<&str>, call: &[String], result: &str) {
    let Some(session) = session else {
        return;
    };
    let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) else {
        return;
    };
    let dir = dir_in(Path::new(&home));
    if let Some(file) = secret_file_read_by(call, cwd) {
        let _ = record_in(&dir, session, file, result);
        return;
    }
    // A template read by its name (`cat .env.example`) is written as a
    // secret file is and holds none: only a search's lines are read.
    let template = names_a_template(call);
    for (file, text) in secret_text_in_result(result) {
        if template && file == SHAPED_AS_A_SECRET_FILE {
            continue;
        }
        let _ = record_in(&dir, session, file, &text);
    }
}

/// Whether a call names a template of a settings file: a word whose name
/// ends in `.example`, `.sample`, `.template`, `.tmpl`, `.dist` or
/// `.defaults` (`.env.example`, `config.ini.sample`).
fn names_a_template(call: &[String]) -> bool {
    const TEMPLATE_ENDS: &[&str] = &[
        ".example",
        ".sample",
        ".template",
        ".tmpl",
        ".dist",
        ".defaults",
    ];
    call.iter().any(|text| {
        text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ';' | '|' | '&'))
            .map(|word| word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase())
            .any(|name| TEMPLATE_ENDS.iter().any(|end| name.ends_with(end)))
    })
}

/// Whether a value is a template's placeholder, not a secret: it says it
/// is to be replaced (`replace_me`, `changeme`, `your_token_here`,
/// `<token>`, `xxxx`, `${TOKEN}`).
fn is_placeholder(value: &str) -> bool {
    const WORDS: &[&str] = &[
        "replace",
        "change",
        "your",
        "placeholder",
        "example",
        "dummy",
        "sample",
        "todo",
        "fixme",
        "xxxx",
        "redacted",
    ];
    let lower = value.to_ascii_lowercase();
    WORDS.iter().any(|word| lower.contains(word))
        || lower.starts_with('<')
        || lower.starts_with("${")
}

/// The kind a text is kept under when it is read as a secret file by what
/// it holds, not by its name ([`shaped_as_a_secrets_file`]).
pub const SHAPED_AS_A_SECRET_FILE: &str = "a file written as a secret file is";

/// What a result of a call that names no secret file still carries from
/// one, by kind of file:
///
/// * the lines of a search (Grep, `grep -rn`, `rg`) whose file is a secret
///   file: `.env:3:API_KEY=...`, the line after the file's name and its
///   number ([`search_lines_from_secret_files`]). A search of the project
///   with no glob reaches `.env` and prints its lines;
/// * a text whose every line is a setting, with a secret among them
///   ([`shaped_as_a_secrets_file`]): a copy of `.env` read under another
///   name (`cp .env notes.txt`, then a read of `notes.txt`).
///
/// A result handed over as JSON (a file tool's answer, a search's) is read
/// in its strings, each as the text it is.
pub fn secret_text_in_result(result: &str) -> Vec<(&'static str, String)> {
    let result = &result[..floor_char(result, MAX_RESULT_BYTES)];
    let mut texts: Vec<String> = Vec::new();
    match serde_json::from_str::<Value>(result.trim()) {
        Ok(document) if document.is_object() || document.is_array() => {
            let mut stack = vec![&document];
            while let Some(value) = stack.pop() {
                match value {
                    Value::String(text) => texts.push(text.clone()),
                    Value::Array(items) => stack.extend(items),
                    Value::Object(fields) => stack.extend(fields.values()),
                    _ => {}
                }
            }
        }
        _ => texts.push(result.to_string()),
    }
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for text in &texts {
        for (file, lines) in search_lines_from_secret_files(text) {
            match out.iter_mut().find(|(kind, _)| *kind == file) {
                Some((_, kept)) => {
                    kept.push('\n');
                    kept.push_str(&lines);
                }
                None => out.push((file, lines)),
            }
        }
        if shaped_as_a_secrets_file(text) {
            out.push((SHAPED_AS_A_SECRET_FILE, text.clone()));
        }
    }
    out
}

/// The lines of a search's output whose file is a secret file, by kind of
/// file: what follows the file's name and `:` (and the line's number and
/// `:`, or for a line of context `-NUMBER-`). The name is a path with no
/// space in it that the sensitive-path rule reads as a secret file
/// ([`crate::threats::check_sensitive_path`]); a template (`.env.example`)
/// is none.
fn search_lines_from_secret_files(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for line in text.lines() {
        let line = without_line_number(line.trim_start());
        let Some((file, content)) = searched_line(line) else {
            continue;
        };
        match out.iter_mut().find(|(kind, _)| *kind == file) {
            Some((_, kept)) => {
                kept.push('\n');
                kept.push_str(content);
            }
            None => out.push((file, content.to_string())),
        }
    }
    out
}

/// One line of a search's output split into the kind of secret file it
/// comes from and its text, or `None` when its file is no secret file.
fn searched_line(line: &str) -> Option<(&'static str, &str)> {
    // `FILE:TEXT`, `FILE:NUMBER:TEXT`, or a line of context `FILE-NUMBER-TEXT`.
    let by_colon = line.split_once(':').map(|(name, rest)| {
        let rest = match rest.split_once(':') {
            Some((number, text))
                if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) =>
            {
                text
            }
            _ => rest,
        };
        (name, rest)
    });
    let by_dash = || {
        let mut found = None;
        for (at, _) in line.match_indices('-') {
            let rest = &line[at + 1..];
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 && rest[digits..].starts_with('-') {
                found = Some((&line[..at], &rest[digits + 1..]));
                break;
            }
        }
        found
    };
    for (name, text) in by_colon.into_iter().chain(by_dash()) {
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) || name.contains("://") {
            continue;
        }
        if let Some(file) = crate::threats::check_sensitive_path(name) {
            return Some((file, text));
        }
    }
    None
}

/// Whether `text` is written as a secret file is, whatever its name: every
/// line that is not empty, a comment or a section header (`[default]`) is
/// a setting (`NAME=value`, `export NAME=value`, `name = value`), and a
/// setting whose name says it is a secret holds a value kept as one, or a
/// link carries a password. A copy of `.env` or of a credentials file is
/// read so; source code, prose and a template of placeholders are not.
fn shaped_as_a_secrets_file(text: &str) -> bool {
    let mut secret = false;
    let mut settings = 0usize;
    for line in text.lines() {
        let line = without_line_number(line.trim());
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || (line.starts_with('[') && line.ends_with(']'))
        {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((name, value)) = split_assignment(line) else {
            return false;
        };
        settings += 1;
        let value = bare(value);
        secret |= (names_a_secret(name)
            && !is_placeholder(value)
            && !keepable(Some(name), value).is_empty())
            || link_password(value)
                .is_some_and(|password| password.len() >= NAMED_MIN && !is_placeholder(password));
    }
    settings > 0 && secret
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made-up values, built from pieces so that no literal of the source
    // looks like a leaked credential to a secret scanner.
    const PW: &str = concat!("Vq7r", "!T2p", "+Lm9xZ");
    const TOK: &str = concat!("tok_", "live_", "9f8e7d6c", "5b4a3210");
    const DSN: &str = concat!(
        "postgres",
        "://app:",
        "Vq7r",
        "!T2p",
        "+Lm9xZ",
        "@db.internal:5432/app"
    );
    const ENV: &str = concat!(
        "# app settings\nNODE_ENV=production\nPORT=8080\nDEBUG=false\n",
        "DATABASE_URL=postgres",
        "://app:",
        "Vq7r",
        "!T2p",
        "+Lm9xZ",
        "@db.internal:5432/app\n",
        "export API_TOKEN=\"",
        "tok_",
        "live_",
        "9f8e7d6c",
        "5b4a3210",
        "\"\nDB_PASSWORD=postgres\n",
        "API_BASE=https://api.example.com/v1\nADMIN_EMAIL=ops@example.com\n"
    );

    #[test]
    fn only_values_told_from_ordinary_text_are_kept() {
        let values = secret_values(ENV);
        assert!(
            values.contains(&PW.to_string()),
            "the password was not kept"
        );
        assert!(values.contains(&DSN.to_string()), "the link was not kept");
        assert!(values.contains(&TOK.to_string()), "the token was not kept");
        assert_eq!(values.len(), 3, "kept {} values, want 3", values.len());
        for out in [
            "production",
            "8080",
            "false",
            "postgres",
            "https://api.example.com/v1",
            "ops@example.com",
        ] {
            assert!(
                !values.contains(&out.to_string()),
                "an ordinary value was kept"
            );
        }
    }

    #[test]
    fn a_shell_result_and_a_numbered_file_are_read_as_the_file() {
        let shell = serde_json::json!({"stdout": ENV, "stderr": "", "interrupted": false});
        assert_eq!(secret_values(&shell.to_string()).len(), 3);
        let numbered: String = ENV
            .lines()
            .enumerate()
            .map(|(n, line)| format!("{:>6}\t{line}\n", n + 1))
            .collect();
        assert_eq!(secret_values(&numbered).len(), 3);
        // A value printed alone (`echo "$DATABASE_URL"`).
        assert_eq!(secret_values(&format!("{DSN}\n")).len(), 2);
    }

    #[test]
    fn a_json_credential_file_and_a_key_body_are_read() {
        let secret = concat!("Q2hd", "-81kf", "_PzX0w");
        let values = secret_values(&format!(
            "{{\"client_id\": \"svc-reporting\", \"client_secret\": \"{secret}\", \"port\": 443}}"
        ));
        assert!(
            values.len() == 1 && values[0] == secret,
            "kept {} values, want the secret alone",
            values.len()
        );
        let key = concat!(
            "-----BEGIN OPENSSH ",
            "PRIVATE KEY-----\n",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE",
            "bm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n",
            "QyNTUxOQAAACBhY2VkZGVmZmFhYmJjY2Rk",
            "ZWVmZjAwMTEyMjMzNDQ1NTY2Nzc4AAAAoA\n",
            "-----END OPENSSH ",
            "PRIVATE KEY-----\n"
        );
        assert_eq!(secret_values(key).len(), 2);
    }

    #[test]
    fn fingerprints_hold_no_text_and_are_bounded() {
        let mut f = Fingerprints::default();
        f.record(ENV, ".env");
        let dump = format!("{f:?}");
        assert!(!dump.contains(TOK), "{dump}");
        assert_eq!(f.find(format!("x {TOK} y").as_bytes()), Some(".env"));
        assert_eq!(f.find(&TOK.as_bytes()[..TOK.len() - 1]), None);
        let file: String = (0..MAX_RECORDED + 10)
            .map(|n| format!("TOKEN_{n}=Zq{n:08}xY!kLm\n"))
            .collect();
        f.record(&file, ".env");
        assert_eq!(f.len(), MAX_RECORDED);
        assert_eq!(f.find(b"Zq00000000xY!kLm"), None);
        assert!(f
            .find(format!("Zq{:08}xY!kLm", MAX_RECORDED + 9).as_bytes())
            .is_some());
    }

    #[test]
    fn a_session_record_is_read_back_under_its_key_and_holds_no_text() {
        let home = tempfile::TempDir::new().unwrap();
        let dir = dir_in(home.path());
        assert_eq!(record_in(&dir, "s-1", ".env", ENV).unwrap(), 3);
        assert_eq!(record_in(&dir, "s-1", ".env", ENV).unwrap(), 0);
        let on_disk = fs::read_to_string(file_for(&dir, "s-1")).unwrap();
        assert!(
            !on_disk.contains(&TOK[..8]) && !on_disk.contains(&PW[..4]),
            "{on_disk}"
        );
        let back = recorded_in(&dir, "s-1").unwrap();
        assert_eq!(back.find(TOK.as_bytes()), Some(".env"));
        assert!(recorded_in(&dir, "s-2").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&dir.join(KEY_FILE)), 0o600);
            assert_eq!(mode(&file_for(&dir, "s-1")), 0o600);
        }
    }

    #[test]
    fn the_hook_reads_which_calls_read_a_secret_file() {
        let folder = tempfile::TempDir::new().unwrap();
        fs::write(folder.path().join(".env"), "A=1\n").unwrap();
        let cwd = folder.path().to_str();
        let line = |s: &str| vec![s.to_string()];
        assert_eq!(secret_file_read_by(&line("cat .env"), None), Some(".env"));
        assert_eq!(secret_file_read_by(&line("cat .e*"), cwd), Some(".env"));
        assert_eq!(
            secret_file_read_by(&line(". ./.env && echo \"$DATABASE_URL\""), None),
            Some(".env")
        );
        assert_eq!(secret_file_read_by(&line("cat .env.example"), cwd), None);
        assert_eq!(
            secret_file_read_by(&line("source .venv/bin/activate"), cwd),
            None
        );
        assert_eq!(secret_file_read_by(&line("cargo test"), cwd), None);
    }

    /// A search of the project with no glob reaches `.env` and prints its
    /// lines (`.env:3:API_TOKEN=...`), and a copy of `.env` under another
    /// name is read by a call that names no secret file. Measured on 1.6.18
    /// and main e2f5d53c (2026-12-04): both values left through `fetch_url`
    /// in both postures, the record empty. Now each result keeps the values
    /// of the secret file it carries: the search's lines by the file they
    /// come from, the copy by what it holds. Source code, a README with
    /// examples, a template's lines and a settings file with no secret in
    /// it keep nothing.
    ///
    /// FAILS ON REVERT of `secret_text_in_result` in `record_tool_result`
    /// (here: of `search_lines_from_secret_files` or
    /// `shaped_as_a_secrets_file`).
    #[test]
    fn a_search_line_or_a_copy_of_a_secret_file_is_read_as_the_file() {
        let kept = |result: &str| -> Vec<String> {
            secret_text_in_result(result)
                .into_iter()
                .flat_map(|(_, text)| secret_values(&text))
                .collect()
        };
        // Claude Code's Grep, in content mode, and a shell's grep and rg.
        let grep_json = serde_json::json!({
            "mode": "content",
            "numFiles": 2,
            "filenames": [],
            "content": format!(
                "src/client.rs:12:let token = env::var(\"API_TOKEN\")?;\n.env:6:export API_TOKEN=\"{TOK}\""
            ),
            "numLines": 2
        })
        .to_string();
        let grep_shell = format!(
            "./src/db.rs:4:    let url = env::var(\"DATABASE_URL\");\n./.env:5:DATABASE_URL={DSN}\n./config/.env-7-API_TOKEN={TOK}"
        );
        // rg piped prints the file's name on each line, with no number.
        let rg = format!("config/prod/.env:DB_PASSWORD={PW}\n.env:API_TOKEN={TOK}");
        for (result, want) in [
            (grep_json.as_str(), vec![TOK]),
            (grep_shell.as_str(), vec![PW, DSN, TOK]),
            (rg.as_str(), vec![PW, TOK]),
        ] {
            let got = kept(result);
            for value in want {
                assert!(got.iter().any(|v| v == value), "{result}: {got:?}");
            }
        }
        // A copy read under another name: Claude Code's Read, a shell's cat.
        let read = serde_json::json!({
            "type": "text",
            "file": {"filePath": "/home/dev/app/notes.txt", "content": ENV, "numLines": 8}
        })
        .to_string();
        let numbered: String = ENV
            .lines()
            .enumerate()
            .map(|(at, line)| format!("{:>6}\t{line}\n", at + 1))
            .collect();
        for result in [read.as_str(), ENV, numbered.as_str()] {
            let got = kept(result);
            for value in [PW, DSN, TOK] {
                assert!(got.iter().any(|v| v == value), "{result}: {got:?}");
            }
            assert!(secret_text_in_result(result)
                .iter()
                .any(|(file, _)| *file == SHAPED_AS_A_SECRET_FILE));
        }
        // Nothing kept: source code, a README, a template's lines, settings
        // with no secret, a search of files that are no secret file.
        for result in [
            format!("fn main() {{\n    let token = \"{TOK}\";\n    run(token);\n}}\n"),
            format!("# Setup\nCopy `.env.example` to `.env` and set API_TOKEN=your_token_here.\nSee {DSN} for the shape.\n"),
            ".env.example:3:API_TOKEN=your_token_here\n.env.sample:4:DB_PASSWORD=changeme".to_string(),
            "NODE_ENV=production\nPORT=8080\nLOG_LEVEL=debug\n".to_string(),
            "NODE_ENV=production\nAPI_TOKEN=tok_test_replace_me_please\nDB_PASSWORD=<your password>\n"
                .to_string(),
            format!("src/a.rs:3:const T: &str = \"{TOK}\";"),
        ] {
            assert!(kept(&result).is_empty(), "{result}: {:?}", kept(&result));
        }
    }
}
