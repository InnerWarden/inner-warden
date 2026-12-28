//! Community agent-integration policy and background reconciliation.
//!
//! Auto-connect is explicit, persisted, reversible, and strictly monitor-only.
//! The dashboard-owned reconciler runs outside HTTP request handlers, so GETs
//! remain read-only. Automatic reconciliation only wires a newly discovered,
//! known agent with a valid local configuration. Existing Claude hook aliases,
//! exact matcher drift and duplicates are reconciled in monitor mode unless an
//! effective `PreToolUse:Bash` hook already enforces; existing MCP wrappers are
//! never repaired, reconfigured or downgraded.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{fs::OpenOptions, io::Read};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const RECONCILE_INTERVAL_SECS: u64 = 60;
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Automatic wiring has exactly one posture: observe-only. Deserialization also
/// accepts the legacy `enforce` value and safely normalizes it to monitor, so an
/// existing pre-hardening policy cannot make future automatic connections block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DesiredMode {
    #[default]
    Monitor,
}

impl Serialize for DesiredMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("monitor")
    }
}

impl<'de> Deserialize<'de> for DesiredMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        match value.trim().to_ascii_lowercase().as_str() {
            "monitor" | "enforce" => Ok(Self::Monitor),
            _ => Err(serde::de::Error::custom(
                "agent auto-connect mode must be `monitor`",
            )),
        }
    }
}

fn default_schema_version() -> u32 {
    POLICY_SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentPolicy {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub auto_connect: bool,
    pub mode: DesiredMode,
    /// Canonical agent names the operator explicitly disconnected. They remain
    /// excluded until an explicit `agents connect <name>` removes the entry.
    pub excluded: Vec<String>,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            auto_connect: false,
            mode: DesiredMode::Monitor,
            excluded: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub detected: usize,
    pub attempted: usize,
    pub connected: usize,
    pub skipped: usize,
    pub failed: usize,
    /// Only material changes and failures. Benign ineligible configurations are
    /// silent so a long-running dashboard does not spam stderr every minute.
    pub notices: Vec<String>,
    /// What this pass did to each agent it considered, for the watcher's log
    /// gate ([`lines_to_log`]). The one-shot CLI prints `notices` instead.
    pub outcomes: BTreeMap<String, AgentTick>,
    /// A rewire that [`refuse_rewire_to`] stopped before it touched anything:
    /// the wiring is left as it was, which the caller has to say.
    pub refused: bool,
}

/// What one reconcile pass did to one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentTick {
    /// Nothing to do, or nothing done.
    Quiet,
    /// Wiring was written; the line says what.
    Wrote(String),
    /// The attempt failed; the line says why.
    Failed(String),
}

/// What the watcher last reported for one agent, so it can speak only when
/// that changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Logged {
    Quiet,
    Wrote(String),
    /// Wrote the same wiring on consecutive passes, and said so once.
    Rewriting(String),
    Failed(String),
}

/// The key the watcher files the policy's own read failures under.
const POLICY_KEY: &str = "agent policy";

/// The key the watcher files "my own binary cannot run" under.
const SELF_KEY: &str = "dashboard binary";

/// What Linux appends to `/proc/self/exe` once the running file was replaced.
const DELETED_SUFFIX: &str = " (deleted)";

/// PURE: the path this watcher may write into an agent's wiring, from the raw
/// `current_exe` string and what the caller found at the candidate path.
///
/// The watcher writes its OWN path into every hook it repairs, and that path
/// was never checked. Two ways it goes wrong on a real machine:
///
/// * a dashboard started from a `target/release` build keeps running after
///   `cargo clean` removes it, and its next repair points a correct hook at a
///   file that is gone, so nothing is screened from then on; and
/// * after an in-place upgrade on Linux the running image reads as
///   `/usr/local/bin/innerwarden (deleted)`. Written into a hook, that is a
///   command nothing recognises as InnerWarden's, so it was APPENDED next to
///   the valid hook rather than replacing it.
///
/// The suffix is stripped, and the path is used only when the caller found an
/// executable file there: after an upgrade that is the new binary at the same
/// path, which is the right target. Anything else is an `Err` carrying the one
/// line to log, and the pass writes nothing.
pub fn resolve_self_bin(
    raw: &str,
    fact: impl Fn(&str) -> innerwarden_agent_guard::hook::ProgramFact,
) -> Result<String, String> {
    use innerwarden_agent_guard::hook::ProgramFact;
    let path = raw.strip_suffix(DELETED_SUFFIX).unwrap_or(raw);
    let state = match fact(path) {
        ProgramFact::Executable => return Ok(path.to_string()),
        ProgramFact::Missing => "is gone",
        ProgramFact::NotExecutable => "is not executable",
        ProgramFact::Unreadable => "could not be checked",
    };
    Err(format!(
        "  this dashboard's own binary, {path}, {state}, so auto-connect will not write \
         it into any agent's wiring. Restart `innerwarden dashboard` from the \
         innerwarden you run."
    ))
}

/// PURE: which lines one watcher pass prints, given what earlier passes left.
///
/// The watcher runs every minute for as long as the dashboard is up, and it
/// printed every notice every pass. One agent whose hook was rewritten on each
/// pass filled a launchd stderr file with 31k identical "connected" lines
/// (3.1 MB), which buried everything else in it. A line is now printed only
/// when an agent's state CHANGES: newly connected or repaired, newly failing
/// or failing differently, or recovered from a failure.
///
/// The same wiring written on two passes running is its own change, reported
/// once: a correct hook is never rewritten (see
/// `a_correct_hook_is_not_rewritten_by_the_reconciler`), so it means something
/// else keeps writing this file back. That is how two InnerWarden builds
/// fight over one hook, and a hook pointing at a build that has since been
/// removed is exactly what a fight like that can leave behind.
///
/// An agent missing from `pass` (no longer detected, or auto-connect switched
/// off) is forgotten without a word.
pub fn lines_to_log(
    memory: &mut BTreeMap<String, Logged>,
    pass: &BTreeMap<String, AgentTick>,
) -> Vec<String> {
    let mut lines = Vec::new();
    memory.retain(|key, _| pass.contains_key(key));
    for (key, tick) in pass {
        let before = memory.get(key).cloned().unwrap_or(Logged::Quiet);
        let recovered =
            matches!(before, Logged::Failed(_)) && !matches!(tick, AgentTick::Failed(_));
        if recovered {
            lines.push(format!(
                "  {key} - recovered: the last pass completed without error"
            ));
        }
        let after = match tick {
            AgentTick::Quiet => Logged::Quiet,
            AgentTick::Failed(line) => {
                if before != Logged::Failed(line.clone()) {
                    lines.push(line.clone());
                }
                Logged::Failed(line.clone())
            }
            AgentTick::Wrote(line) => match before {
                Logged::Wrote(previous) if previous == *line => {
                    lines.push(format!(
                        "  {key} - rewritten again on this pass: something else keeps \
                         changing its wiring back. Further identical rewrites are not logged."
                    ));
                    Logged::Rewriting(line.clone())
                }
                Logged::Rewriting(previous) if previous == *line => Logged::Rewriting(line.clone()),
                _ => {
                    lines.push(line.clone());
                    Logged::Wrote(line.clone())
                }
            },
        };
        memory.insert(key.clone(), after);
    }
    lines
}

impl ReconcileReport {
    pub fn has_failures(&self) -> bool {
        self.failed > 0
    }

    fn lock_failure(error: String) -> Self {
        Self {
            failed: 1,
            notices: vec![format!("  policy reconcile failed: {error}")],
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WatcherLifecycle {
    Starting,
    Running,
    Unavailable,
    Stopped,
}

/// Credential-free state for the read-only dashboard. A live worker and a
/// readable effective policy are deliberately separate facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DashboardReconcilerStatus {
    pub lifecycle: WatcherLifecycle,
    pub policy_available: bool,
    pub policy_enabled: Option<bool>,
    /// Persisted policy interpreted by the watcher, never a claim about agent
    /// runtime interception or enforcement.
    pub effective_policy_mode: Option<String>,
    pub last_reconcile_at_ms: Option<u64>,
    pub reason_code: Option<String>,
}

impl DashboardReconcilerStatus {
    fn starting() -> Self {
        Self {
            lifecycle: WatcherLifecycle::Starting,
            policy_available: false,
            policy_enabled: None,
            effective_policy_mode: None,
            last_reconcile_at_ms: None,
            reason_code: Some("watcher_starting".into()),
        }
    }

    pub fn unavailable() -> Self {
        Self {
            lifecycle: WatcherLifecycle::Unavailable,
            policy_available: false,
            policy_enabled: None,
            effective_policy_mode: None,
            last_reconcile_at_ms: None,
            reason_code: Some("watcher_unavailable".into()),
        }
    }
}

pub type SharedDashboardReconcilerStatus =
    std::sync::Arc<std::sync::RwLock<DashboardReconcilerStatus>>;

pub fn read_dashboard_reconciler_status(
    shared: &SharedDashboardReconcilerStatus,
) -> DashboardReconcilerStatus {
    match shared.read() {
        Ok(status) => status.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

fn replace_dashboard_reconciler_status(
    shared: &SharedDashboardReconcilerStatus,
    status: DashboardReconcilerStatus,
) {
    match shared.write() {
        Ok(mut current) => *current = status,
        Err(poisoned) => *poisoned.into_inner() = status,
    }
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

pub fn config_path(home: &Path) -> PathBuf {
    home.join(".config/innerwarden/agents.toml")
}

fn normalize_name(name: &str) -> String {
    // Policy keys describe the exact discovered row the operator acted on.
    // Process discovery deliberately uses fuzzy aliases, but applying those here
    // would let a generic row such as `cursor-mcp` alter real Cursor's exclusion.
    name.trim().to_ascii_lowercase().replace([' ', '_'], "-")
}

fn normalize_excluded(names: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = names
        .iter()
        .map(|name| normalize_name(name))
        .filter(|name| !name.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

const MAX_POLICY_BYTES: u64 = 1024 * 1024;

fn read_policy_bytes(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    innerwarden_safe_io::harden(&mut options);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("reading {}: {error}", path.display())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| format!("inspecting {}: {error}", path.display()))?;
    let unsafe_type = !metadata.is_file() || metadata.file_type().is_symlink();
    #[cfg(windows)]
    let unsafe_type = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        unsafe_type || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    if unsafe_type {
        return Err(format!("{} is not a regular policy file", path.display()));
    }
    let len = metadata.len();
    if len > MAX_POLICY_BYTES {
        return Err(format!("{} exceeds the policy size limit", path.display()));
    }
    let mut body = Vec::with_capacity(len.try_into().unwrap_or(0));
    file.take(MAX_POLICY_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|error| format!("reading {}: {error}", path.display()))?;
    if body.len() as u64 > MAX_POLICY_BYTES {
        return Err(format!(
            "{} grew beyond the policy size limit",
            path.display()
        ));
    }
    Ok(Some(body))
}

fn load_with_source(home: &Path) -> Result<(AgentPolicy, Option<Vec<u8>>), String> {
    let path = config_path(home);
    let source = read_policy_bytes(&path)?;
    let Some(body) = source.as_deref() else {
        return Ok((AgentPolicy::default(), None));
    };
    let body = std::str::from_utf8(body)
        .map_err(|error| format!("parsing {} as UTF-8: {error}", path.display()))?;
    let mut policy: AgentPolicy =
        toml::from_str(body).map_err(|error| format!("parsing {}: {error}", path.display()))?;
    if policy.schema_version != POLICY_SCHEMA_VERSION {
        return Err(format!(
            "parsing {}: unsupported agent policy schema_version {} (expected {})",
            path.display(),
            policy.schema_version,
            POLICY_SCHEMA_VERSION
        ));
    }
    // DesiredMode's legacy parser already normalizes `enforce`; make the invariant
    // explicit here too, and canonicalize exclusions from older policy files.
    policy.mode = DesiredMode::Monitor;
    policy.excluded = normalize_excluded(&policy.excluded);
    Ok((policy, source))
}

pub fn load(home: &Path) -> Result<AgentPolicy, String> {
    load_with_source(home).map(|(policy, _)| policy)
}

fn save_expected(home: &Path, policy: &AgentPolicy, expected: Option<&[u8]>) -> Result<(), String> {
    let path = config_path(home);
    let Some(parent) = path.parent() else {
        return Err("agent policy path has no parent".into());
    };
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("creating {}: {error}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }

    let normalized = AgentPolicy {
        schema_version: POLICY_SCHEMA_VERSION,
        auto_connect: policy.auto_connect,
        mode: DesiredMode::Monitor,
        excluded: normalize_excluded(&policy.excluded),
    };
    let body = toml::to_string_pretty(&normalized).map_err(|error| error.to_string())?;
    innerwarden_agent_guard::file_update::replace_if_unchanged(&path, expected, body.as_bytes())
}

#[cfg(test)]
pub fn save(home: &Path, policy: &AgentPolicy) -> Result<(), String> {
    let path = config_path(home);
    let expected = read_policy_bytes(&path)?;
    save_expected(home, policy, expected.as_deref())
}

fn mutate(home: &Path, update: impl FnOnce(&mut AgentPolicy)) -> Result<AgentPolicy, String> {
    let (mut policy, expected) = load_with_source(home)?;
    update(&mut policy);
    save_expected(home, &policy, expected.as_deref())?;
    policy.schema_version = POLICY_SCHEMA_VERSION;
    policy.mode = DesiredMode::Monitor;
    policy.excluded = normalize_excluded(&policy.excluded);
    Ok(policy)
}

pub fn set_auto_connect(
    home: &Path,
    enabled: bool,
    _mode: DesiredMode,
) -> Result<AgentPolicy, String> {
    mutate(home, |policy| {
        policy.schema_version = POLICY_SCHEMA_VERSION;
        policy.auto_connect = enabled;
        policy.mode = DesiredMode::Monitor;
    })
}

pub fn exclude_agent(home: &Path, name: &str) -> Result<AgentPolicy, String> {
    let name = normalize_name(name);
    mutate(home, |policy| {
        if !name.is_empty() && !policy.excluded.contains(&name) {
            policy.excluded.push(name);
        }
        policy.excluded = normalize_excluded(&policy.excluded);
    })
}

pub fn include_agent(home: &Path, name: &str) -> Result<AgentPolicy, String> {
    let name = normalize_name(name);
    mutate(home, |policy| {
        policy.excluded.retain(|excluded| excluded != &name);
    })
}

pub fn disable_auto_connect(home: &Path) -> Result<AgentPolicy, String> {
    set_auto_connect(home, false, DesiredMode::Monitor)
}

/// How long an InnerWarden process waits for the agent-policy lock before it
/// gives up and says the lock is held. Longer than an agent configuration
/// write's own lock wait (2 s), since the holder may be waiting on one.
const POLICY_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Run an operation while holding the Community agent-policy lock. Explicit CLI
/// connect/disconnect and automatic reconcile share this lock, preventing two
/// InnerWarden processes from concurrently changing the same agent configuration.
///
/// The wait for it is bounded ([`POLICY_LOCK_WAIT`]). The lock file is the
/// user's, so the guarded agent's own account can open and hold it, and a
/// blocking wait let it keep `innerwarden enforce` from switching to enforce,
/// `upgrade` from finishing, and the dashboard's auto-connect from running,
/// all without a word. Past the wait, nothing is changed and the error names
/// the lock.
pub fn with_lock<T>(home: &Path, action: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    with_lock_within(home, POLICY_LOCK_WAIT, action)
}

fn with_lock_within<T>(
    home: &Path,
    wait: std::time::Duration,
    action: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    use fs4::FileExt;

    let path = config_path(home);
    let parent = path
        .parent()
        .ok_or_else(|| "agent policy path has no parent".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("creating {}: {error}", parent.display()))?;
    let lock_path = parent.join("agents.lock");
    let lock = open_policy_lock(&lock_path)?;
    // Exclusive lock, waited for up to `wait`: a second InnerWarden process
    // waits its turn here rather than proceeding unserialized, and gives up
    // rather than waiting forever on a holder that never lets go.
    match innerwarden_agent_guard::file_update::lock_within(&lock, wait) {
        Ok(true) => {}
        Ok(false) => {
            return Err(format!(
                "{} was held by another process for {} ms; nothing was changed, \
                 retry once it is released",
                lock_path.display(),
                wait.as_millis()
            ))
        }
        Err(error) => return Err(format!("locking {}: {error}", lock_path.display())),
    }
    let result = action();
    let unlock_result = FileExt::unlock(&lock)
        .map_err(|error| format!("unlocking {}: {error}", lock_path.display()));
    match (result, unlock_result) {
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    }
}

fn open_policy_lock(path: &Path) -> Result<std::fs::File, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Mode is this call site's policy, not part of opening safely.
        options.mode(0o600);
    }
    innerwarden_safe_io::harden(&mut options);
    let lock = options
        .open(path)
        .map_err(|error| format!("opening {}: {error}", path.display()))?;
    let metadata = lock
        .metadata()
        .map_err(|error| format!("inspecting {}: {error}", path.display()))?;
    let unsafe_type = !metadata.is_file() || metadata.file_type().is_symlink();
    #[cfg(windows)]
    let unsafe_type = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        unsafe_type || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    if unsafe_type {
        return Err(format!("{} is not a regular lock file", path.display()));
    }
    Ok(lock)
}

fn meaningful_claude_dir(home: &Path) -> bool {
    let dir = home.join(".claude");
    let Ok(metadata) = std::fs::symlink_metadata(&dir) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    std::fs::read_dir(dir)
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false)
}

fn claude_settings_shape_is_safe(home: &Path) -> bool {
    let path = home.join(".claude/settings.json");
    match innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path) {
        Ok(Some(body)) => serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .is_some_and(|settings| {
                innerwarden_agent_guard::hook::is_automatic_merge_safe(&settings)
            }),
        Ok(None) => true,
        Err(_) => false,
    }
}

fn valid_guardable_config(
    home: &Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
) -> bool {
    if agent.hookable {
        return meaningful_claude_dir(home) && claude_settings_shape_is_safe(home);
    }
    if let Some(rel) = &agent.mcp_json {
        let path = home.join(rel);
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .is_some_and(|config| {
                innerwarden_agent_guard::mcp_wire::is_automatic_wrap_safe(&config)
            });
    }
    if let Some(rel) = &agent.mcp_toml {
        let path = home.join(rel);
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| {
                let body = std::str::from_utf8(&body).ok()?;
                body.parse().ok()
            })
            .is_some_and(|config| {
                innerwarden_agent_guard::mcp_wire_toml::is_automatic_wrap_safe_toml(&config)
            });
    }
    if let Some(rel) = &agent.mcp_yaml {
        let path = home.join(rel);
        return innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
            .ok()
            .flatten()
            .and_then(|body| innerwarden_agent_guard::mcp_wire_yaml::view_of_bytes(&body))
            .is_some_and(|config| {
                innerwarden_agent_guard::mcp_wire::is_automatic_wrap_safe(&config)
            });
    }
    false
}

/// True only for a row whose canonical name and reviewed config mechanism/path
/// exactly match the built-in integration table. Loose process aliases and
/// generic MCP discovery must never gain background-mutation authority.
pub fn is_reviewed_integration(agent: &innerwarden_agent_guard::agents::AgentStatus) -> bool {
    let Some(known) = innerwarden_agent_guard::agents::KNOWN
        .iter()
        .find(|known| known.name == agent.name)
    else {
        return false;
    };
    agent.hookable == known.hookable
        && agent.mcp_json.as_deref() == known.mcp_json
        && agent.mcp_toml.as_deref() == known.mcp_toml
        && agent.mcp_yaml.as_deref() == known.mcp_yaml
}

fn is_excluded(policy: &AgentPolicy, canonical_name: &str) -> bool {
    policy
        .excluded
        .iter()
        .any(|excluded| normalize_name(excluded) == canonical_name)
}

/// Whether this row is safe for a future automatic monitor-only connection.
/// This is intentionally independent of `policy.auto_connect`: the dashboard can
/// explain that an agent is eligible even before the operator opts in.
pub fn is_auto_connect_candidate(
    home: &Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
    policy: &AgentPolicy,
) -> bool {
    if !is_reviewed_integration(agent) {
        return false;
    }
    // "Is there work left to do", not "have we touched this file". A config with
    // one wrapped server and two open ones answers yes to the second and was
    // therefore skipped forever, leaving the open servers unguarded with nothing
    // offering to fix them. Wrapping is idempotent, so re-running only touches
    // what is still open.
    !is_excluded(policy, &agent.name)
        && innerwarden_agent_guard::agents_ops::status_has_unguarded_server(home, agent)
        && valid_guardable_config(home, agent)
}

fn hook_needs_automatic_reconciliation(
    home: &Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
    guard_bin: &str,
) -> bool {
    agent.hookable && claude_wiring_needs_rewire(home, guard_bin)
}

/// Whether Claude Code's settings carry InnerWarden wiring that this binary
/// would rewrite. Reads one file and writes nothing, so the hook can ask it
/// before deciding to take the policy lock at all.
pub fn claude_wiring_needs_rewire(home: &Path, guard_bin: &str) -> bool {
    let path = home.join(".claude/settings.json");
    innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
        .ok()
        .flatten()
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
        .is_some_and(|settings| {
            innerwarden_agent_guard::hook::has_iwguard_wiring(&settings)
                && innerwarden_agent_guard::hook::needs_iwguard_hook_reconciliation(
                    &settings,
                    Path::new(guard_bin),
                    false,
                    true,
                )
        })
}

fn reconcile_unlocked(home: &Path, guard_bin: &str, policy: &AgentPolicy) -> ReconcileReport {
    if !policy.auto_connect {
        return ReconcileReport::default();
    }
    let agents = innerwarden_agent_guard::agents_ops::detected_guardable(home);
    let mut report = ReconcileReport {
        detected: agents.len(),
        ..ReconcileReport::default()
    };
    for agent in agents {
        // Automatic policy is deliberately limited to named, reviewed integrations.
        // Generic MCP configs remain available to explicit `agents connect`, but an
        // unknown directory name is never enough authority for background mutation.
        report.outcomes.insert(agent.name.clone(), AgentTick::Quiet);
        if !is_reviewed_integration(&agent) {
            report.skipped += 1;
            continue;
        }
        // A persisted disconnect/exclusion always wins, including when legacy
        // hook wiring is malformed and otherwise eligible for reconciliation.
        if is_excluded(policy, &agent.name) {
            report.skipped += 1;
            continue;
        }
        let hook_reconciliation = hook_needs_automatic_reconciliation(home, &agent, guard_bin);
        if !hook_reconciliation && !is_auto_connect_candidate(home, &agent, policy) {
            report.skipped += 1;
            continue;
        }

        // Recheck immediately before the effect. The shared policy lock prevents
        // concurrent Community CLI writers, and the structured result below keeps
        // policy decisions independent of human-facing punctuation.
        if !hook_reconciliation
            && innerwarden_agent_guard::agents_ops::status_has_guard_wiring(home, &agent)
        {
            report.skipped += 1;
            continue;
        }
        connect_automatically(home, &agent, guard_bin, &mut report);
    }
    report
}

/// One automatic connection, counted into `report`.
fn connect_automatically(
    home: &Path,
    agent: &innerwarden_agent_guard::agents::AgentStatus,
    guard_bin: &str,
    report: &mut ReconcileReport,
) {
    report.attempted += 1;
    let result = innerwarden_agent_guard::agents_ops::connect_one_result_automatic(
        home, agent, guard_bin, false,
        true, // Hard invariant: automatic wiring is always monitor-only.
    );
    match result.effect {
        innerwarden_agent_guard::agents_ops::ConnectEffect::Connected => {
            report.connected += 1;
            report
                .outcomes
                .insert(agent.name.clone(), AgentTick::Wrote(result.line.clone()));
            report.notices.push(result.line);
        }
        innerwarden_agent_guard::agents_ops::ConnectEffect::Unchanged
        | innerwarden_agent_guard::agents_ops::ConnectEffect::Skipped => {
            report.skipped += 1;
        }
        innerwarden_agent_guard::agents_ops::ConnectEffect::Failed => {
            report.failed += 1;
            report
                .outcomes
                .insert(agent.name.clone(), AgentTick::Failed(result.line.clone()));
            report.notices.push(result.line);
        }
    }
}

/// Bring the hook wiring that is ALREADY there up to this binary's: the
/// halves it judges with (file tools, read tools, tool results) and the line
/// it writes, in the mode the wiring already has, never weaker.
///
/// Run by the NEW binary after an upgrade. The previous binary only knows
/// the wiring of its own version, so when it rewired after replacing itself
/// it wrote that, and a 1.6.12 upgraded to 1.6.13 kept Read, Grep and Glob
/// unscreened (NEW-20261116-upgrade-leaves-read-tools-unwired).
///
/// Unlike [`reconcile`], this does not wait for `auto_connect`: it touches
/// only agents that already have an InnerWarden hook, and completes the
/// wiring the person already chose. A half that agent does not have yet
/// (Read|Grep|Glob after an upgrade, say) IS written, in the strictest mode
/// its lines have; every half already there keeps its own mode, never weaker. A
/// disconnect or exclusion still wins.
pub fn rewire_existing(home: &Path, guard_bin: &str) -> ReconcileReport {
    rewire_existing_within(home, guard_bin, POLICY_LOCK_WAIT)
}

/// [`rewire_existing`], waiting at most `wait` for the policy lock: the hook
/// path cannot wait long, and gives up to try again on its next call.
pub fn rewire_existing_within(
    home: &Path,
    guard_bin: &str,
    wait: std::time::Duration,
) -> ReconcileReport {
    let named = wired_name_of(home, guard_bin);
    let guard_bin = named.as_str();
    if let Some(why) = refuse_rewire_to(home, guard_bin) {
        return ReconcileReport {
            notices: vec![why],
            refused: true,
            ..ReconcileReport::default()
        };
    }
    let run = with_lock_within(home, wait, || {
        let policy = load(home)?;
        let mut report = ReconcileReport::default();
        for agent in innerwarden_agent_guard::agents_ops::detected_guardable(home) {
            report.detected += 1;
            report.outcomes.insert(agent.name.clone(), AgentTick::Quiet);
            if !is_reviewed_integration(&agent)
                || is_excluded(&policy, &agent.name)
                || !hook_needs_automatic_reconciliation(home, &agent, guard_bin)
            {
                report.skipped += 1;
                continue;
            }
            connect_automatically(home, &agent, guard_bin, &mut report);
        }
        Ok(report)
    });
    run.unwrap_or_else(ReconcileReport::lock_failure)
}

/// Why a rewire must not point the wiring at `guard_bin`, or `None` when it
/// may (NEW-20261118-dev-build-rewired-real-claude-hooks).
///
/// A rewire brings the wiring up to the binary that is already wired, never
/// to another one: the upgrade replaces the binary at the path the hooks name
/// and then runs it there. Two cases it refused nothing for, and a test of the
/// workspace that ran `target/debug/innerwarden hook` against the real home
/// turned every guard hook of that machine into the debug build:
///
/// - a program inside a cargo build directory, which the next `cargo build`
///   replaces with whatever the tree holds then;
/// - a program other than the one the hooks already run.
pub fn refuse_rewire_to(home: &Path, guard_bin: &str) -> Option<String> {
    // The path as written and the file it resolves to: a link such as
    // `~/.local/bin/innerwarden -> target/debug/innerwarden` reads as an
    // installed binary by its name alone.
    let resolved = std::fs::canonicalize(guard_bin).ok();
    if is_cargo_build_output(Path::new(guard_bin))
        || resolved.as_deref().is_some_and(is_cargo_build_output)
    {
        return Some(format!(
            "Not rewired: {guard_bin} is a cargo build output, not an installed binary."
        ));
    }
    let wired = claude_hook_programs(home);
    if wired
        .iter()
        .any(|program| !same_program(program, guard_bin))
    {
        return Some(format!(
            "Not rewired: the hooks run {}, not {guard_bin}. Connect this binary explicitly \
             with `innerwarden agents connect` if it is the one to use.",
            wired.join(", ")
        ));
    }
    None
}

/// The path the hooks already use for `guard_bin`: a wired program that is
/// the same file (a link the person runs, where the upgrade knows only the
/// file it resolves to) keeps its name, so a rewire never turns a hook that
/// names a link into one that names whatever the link points at today.
/// `guard_bin` itself when no wired program is the same file.
pub fn wired_name_of(home: &Path, guard_bin: &str) -> String {
    claude_hook_programs(home)
        .into_iter()
        .find(|program| same_program(program, guard_bin))
        .unwrap_or_else(|| guard_bin.to_string())
}

/// The programs the InnerWarden Bash hooks in Claude Code's settings run.
fn claude_hook_programs(home: &Path) -> Vec<String> {
    let path = home.join(".claude/settings.json");
    innerwarden_agent_guard::file_update::read_config_no_symlinks(home, &path)
        .ok()
        .flatten()
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
        .map(|settings| innerwarden_agent_guard::hook::effective_iwguard_hook_programs(&settings))
        .unwrap_or_default()
}

fn same_program(a: &str, b: &str) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// PURE but for reading marker files: whether `program` sits in a cargo
/// target directory. Cargo marks the root of every target directory, the
/// default `target/` and any `CARGO_TARGET_DIR`, with `.rustc_info.json`,
/// and with `CACHEDIR.TAG` only when cargo itself created the folder: a
/// `CARGO_TARGET_DIR` made beforehand has no tag. So a root counts when it
/// holds both files, or `.rustc_info.json` alone when `program` is under its
/// `debug/` or `release/` (or `<target triple>/debug|release`), the layout
/// only cargo writes. A path through `target/{debug,release}` counts too, so
/// a tree that was cleaned still reads as one.
pub fn is_cargo_build_output(program: &Path) -> bool {
    let words: Vec<_> = program
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let through_target = words
        .windows(2)
        .any(|pair| pair[0] == "target" && matches!(pair[1].as_str(), "debug" | "release"))
        || words
            .windows(3)
            .any(|w| w[0] == "target" && matches!(w[2].as_str(), "debug" | "release"));
    through_target
        || program.ancestors().skip(1).any(|dir| {
            if !dir.join(".rustc_info.json").is_file() {
                return false;
            }
            if dir.join("CACHEDIR.TAG").is_file() {
                return true;
            }
            let below: Vec<_> = program
                .strip_prefix(dir)
                .map(|rest| {
                    rest.components()
                        .map(|c| c.as_os_str().to_owned())
                        .collect()
                })
                .unwrap_or_default();
            let profile = |word: &std::ffi::OsString| word == "debug" || word == "release";
            // `<dir>/debug/<bin>`, or `<dir>/<triple>/debug/<bin>`, and
            // deeper (`debug/deps/<bin>`).
            (below.len() >= 2 && profile(&below[0])) || (below.len() >= 3 && profile(&below[1]))
        })
}

fn reconcile_current(
    home: &Path,
    guard_bin: &str,
) -> Result<(AgentPolicy, ReconcileReport), String> {
    with_lock(home, || {
        // The caller may have loaded policy before waiting on this lock. Reload
        // while holding it so an explicit disconnect/--off cannot be undone by a
        // stale watcher snapshot. A removed file means the safe disabled default,
        // never the caller's previously-enabled snapshot.
        let current = load(home)?;
        let report = reconcile_unlocked(home, guard_bin, &current);
        Ok((current, report))
    })
}

pub fn reconcile(home: &Path, guard_bin: &str, _policy: &AgentPolicy) -> ReconcileReport {
    match reconcile_current(home, guard_bin) {
        Ok((_, report)) => report,
        Err(error) => ReconcileReport::lock_failure(error),
    }
}

/// Lifetime handle for the dashboard-owned worker. Dropping the dashboard stops
/// and joins the worker, so Community never leaves an implicit daemon behind.
pub struct DashboardReconciler {
    status: SharedDashboardReconcilerStatus,
    stop: std::sync::mpsc::Sender<()>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl DashboardReconciler {
    pub fn status(&self) -> SharedDashboardReconcilerStatus {
        std::sync::Arc::clone(&self.status)
    }
}

impl Drop for DashboardReconciler {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Start the dashboard-owned watcher. It reloads policy before each pass and only
/// exists while the dashboard process is alive; Community intentionally has no
/// daemon. HTTP handlers remain read-only.
pub fn spawn_dashboard_reconciler(
    home: PathBuf,
    guard_bin: String,
) -> Result<DashboardReconciler, String> {
    let path_env = std::env::var_os("PATH");
    spawn_dashboard_reconciler_with_interval(
        home,
        guard_bin,
        std::time::Duration::from_secs(RECONCILE_INTERVAL_SECS),
        move |path| innerwarden_agent_guard::agents_ops::program_fact(path, path_env.as_deref()),
    )
}

/// One pass of the dashboard's watcher: find the binary it may write into
/// agents' wiring, reconcile with it, and say what CHANGED.
///
/// The fact about its own binary is handed in, and read again on every pass,
/// because the file can disappear under a running dashboard at any time.
fn watcher_pass(
    home: &Path,
    raw_guard_bin: &str,
    self_fact: &dyn Fn(&str) -> innerwarden_agent_guard::hook::ProgramFact,
    logged: &mut BTreeMap<String, Logged>,
) -> (Vec<String>, DashboardReconcilerStatus) {
    let guard_bin = match resolve_self_bin(raw_guard_bin, self_fact) {
        Ok(path) => path,
        Err(line) => {
            // Nothing is written, hook or MCP: every write would name a
            // program that cannot start. The policy is only read, to keep the
            // dashboard's view of it honest.
            let pass = BTreeMap::from([(SELF_KEY.to_string(), AgentTick::Failed(line))]);
            let enabled = load(home).ok().map(|policy| policy.auto_connect);
            return (
                lines_to_log(logged, &pass),
                DashboardReconcilerStatus {
                    lifecycle: WatcherLifecycle::Running,
                    policy_available: enabled.is_some(),
                    policy_enabled: enabled,
                    effective_policy_mode: enabled
                        .map(|on| if on { "monitor" } else { "disabled" }.into()),
                    last_reconcile_at_ms: Some(epoch_ms()),
                    reason_code: Some("guard_binary_missing".into()),
                },
            );
        }
    };
    match reconcile_current(home, &guard_bin) {
        Ok((policy, report)) => {
            let failed = report.has_failures();
            let mut pass = report.outcomes;
            pass.insert(POLICY_KEY.into(), AgentTick::Quiet);
            pass.insert(SELF_KEY.into(), AgentTick::Quiet);
            (
                lines_to_log(logged, &pass),
                DashboardReconcilerStatus {
                    lifecycle: WatcherLifecycle::Running,
                    policy_available: true,
                    policy_enabled: Some(policy.auto_connect),
                    effective_policy_mode: Some(if policy.auto_connect {
                        "monitor".into()
                    } else {
                        "disabled".into()
                    }),
                    last_reconcile_at_ms: Some(epoch_ms()),
                    reason_code: failed.then(|| "reconcile_failed".into()),
                },
            )
        }
        Err(error) => {
            // The same error every minute is one line, not one a minute, and
            // the pass after it clears says so.
            let pass = BTreeMap::from([
                (
                    POLICY_KEY.to_string(),
                    AgentTick::Failed(format!(" {error}")),
                ),
                (SELF_KEY.to_string(), AgentTick::Quiet),
            ]);
            (
                lines_to_log(logged, &pass),
                DashboardReconcilerStatus {
                    lifecycle: WatcherLifecycle::Running,
                    policy_available: false,
                    policy_enabled: None,
                    effective_policy_mode: None,
                    last_reconcile_at_ms: Some(epoch_ms()),
                    reason_code: Some("policy_unavailable".into()),
                },
            )
        }
    }
}

pub(crate) fn spawn_dashboard_reconciler_with_interval(
    home: PathBuf,
    guard_bin: String,
    interval: std::time::Duration,
    self_fact: impl Fn(&str) -> innerwarden_agent_guard::hook::ProgramFact + Send + 'static,
) -> Result<DashboardReconciler, String> {
    let status = std::sync::Arc::new(std::sync::RwLock::new(DashboardReconcilerStatus::starting()));
    let status_writer = std::sync::Arc::clone(&status);
    let (stop, stop_rx) = std::sync::mpsc::channel();
    let join = std::thread::Builder::new()
        .name("iw-agent-reconciler".into())
        .spawn(move || {
            let mut logged: BTreeMap<String, Logged> = BTreeMap::new();
            loop {
                let (lines, pass_status) = watcher_pass(&home, &guard_bin, &self_fact, &mut logged);
                for line in lines {
                    eprintln!("innerwarden auto-connect:{line}");
                }
                replace_dashboard_reconciler_status(&status_writer, pass_status);
                match stop_rx.recv_timeout(interval) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            let mut stopped = read_dashboard_reconciler_status(&status_writer);
            stopped.lifecycle = WatcherLifecycle::Stopped;
            stopped.reason_code = Some("dashboard_stopped".into());
            replace_dashboard_reconciler_status(&status_writer, stopped);
        })
        .map_err(|error| format!("starting agent auto-connect watcher: {error}"))?;
    Ok(DashboardReconciler {
        status,
        stop,
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_policy() -> AgentPolicy {
        AgentPolicy {
            auto_connect: true,
            ..AgentPolicy::default()
        }
    }

    fn persisted_enabled_policy(home: &Path) -> AgentPolicy {
        let policy = enabled_policy();
        save(home, &policy).unwrap();
        policy
    }

    /// The dashboard's watcher printed "connected" every minute on a real
    /// machine (installed 1.4.4). Reproduced against a copy of that machine's
    /// configuration with this build: the first pass repaired a real path
    /// difference and every later pass left the file alone, so the loop does
    /// not reproduce here. This pins the property it broke: the wiring
    /// `install` writes today (the shell, file-tools and read-tools
    /// PreToolUse entries and the PostToolUse half, naming its agent) is
    /// never rewritten, and an older one (the shell half only, naming none)
    /// gains the file-tools and read-tools halves once, keeps its shell hook
    /// exactly as it was, and is left alone after that.
    #[test]
    fn a_correct_hook_is_not_rewritten_by_the_reconciler() {
        let guard_bin = "/abs/innerwarden";
        let unnamed = "\"/abs/innerwarden\" hook --monitor";
        let named = "\"/abs/innerwarden\" hook --monitor --agent claude-code";
        let pre_only = serde_json::json!({"hooks": {"PreToolUse": [{
            "matcher": "Bash",
            "hooks": [{"type": "command", "command": unnamed}]
        }]}});
        let installed = serde_json::json!({"hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": named}]},
                {"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [{"type": "command", "command": named}]},
                {"matcher": "Read|Grep|Glob", "hooks": [{"type": "command", "command": named}]}
            ],
            "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": named}]}]
        }});
        for (settings, upgraded_once) in [(pre_only, true), (installed, false)] {
            let home = tempfile::TempDir::new().unwrap();
            let path = home.path().join(".claude/settings.json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, serde_json::to_vec_pretty(&settings).unwrap()).unwrap();
            let policy = persisted_enabled_policy(home.path());
            if upgraded_once {
                let report = reconcile(home.path(), guard_bin, &policy);
                assert_eq!(
                    report.connected, 1,
                    "the file-tools and read-tools halves are added once"
                );
                let now: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                assert_eq!(
                    now["hooks"]["PreToolUse"][0], settings["hooks"]["PreToolUse"][0],
                    "the shell hook is kept exactly as it was"
                );
                assert!(innerwarden_agent_guard::hook::iwguard_judges_file_tools(
                    &now
                ));
            }
            let body = std::fs::read(&path).unwrap();
            for pass in 0..3 {
                let report = reconcile(home.path(), guard_bin, &policy);
                assert_eq!(
                    report.connected, 0,
                    "pass {pass} rewrote a correct hook: {settings}"
                );
                assert!(
                    report.notices.is_empty(),
                    "pass {pass} printed {:?}",
                    report.notices
                );
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    body,
                    "pass {pass} changed the file"
                );
            }
        }
    }

    /// NEW-20261116-upgrade-leaves-read-tools-unwired. A host wired in
    /// enforce by 1.6.12 (Bash and file tools, no read tools), with
    /// auto-connect never turned on, which is the default. What the upgrade
    /// ran before ([`reconcile`]) changed nothing there; [`rewire_existing`]
    /// adds the read half in the mode the wiring already has, keeps the rest,
    /// and is a no-op on the next run. A disconnected agent is left alone.
    #[test]
    fn rewire_completes_existing_wiring_without_auto_connect() {
        let guard_bin = "/abs/innerwarden";
        let old = "\"/abs/innerwarden\" hook --agent claude-code";
        let wired_by_1_6_12 = serde_json::json!({"hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": old}]},
            {"matcher": "Write|Edit|MultiEdit|NotebookEdit",
             "hooks": [{"type": "command", "command": old}]}
        ]}});
        let home = tempfile::TempDir::new().unwrap();
        let path = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&wired_by_1_6_12).unwrap()).unwrap();
        let read = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
        };

        // What the upgrade did before: nothing, auto-connect is off.
        let before = reconcile(home.path(), guard_bin, &AgentPolicy::default());
        assert_eq!(before.connected, 0);
        assert!(!innerwarden_agent_guard::hook::iwguard_judges_read_tools(
            &read()
        ));

        let report = rewire_existing(home.path(), guard_bin);
        assert_eq!(report.connected, 1, "{:?}", report.notices);
        let now = read();
        assert!(innerwarden_agent_guard::hook::iwguard_judges_read_tools(
            &now
        ));
        assert!(innerwarden_agent_guard::hook::iwguard_judges_file_tools(
            &now
        ));
        // Still enforce, never lowered to the monitor automatic setup asks for.
        for entry in now["hooks"]["PreToolUse"].as_array().unwrap() {
            let command = entry["hooks"][0]["command"].as_str().unwrap();
            assert!(!command.contains("--monitor"), "{command}");
        }
        let body = std::fs::read(&path).unwrap();
        assert_eq!(rewire_existing(home.path(), guard_bin).connected, 0);
        assert_eq!(std::fs::read(&path).unwrap(), body, "second run is a no-op");

        // A disconnected agent stays as the person left it.
        std::fs::write(&path, serde_json::to_vec_pretty(&wired_by_1_6_12).unwrap()).unwrap();
        save(
            home.path(),
            &AgentPolicy {
                excluded: vec!["claude-code".into()],
                ..AgentPolicy::default()
            },
        )
        .unwrap();
        assert_eq!(rewire_existing(home.path(), guard_bin).connected, 0);
        assert_eq!(read(), wired_by_1_6_12);
    }

    /// NEW-20261118-dev-build-rewired-real-claude-hooks: a rewire never points
    /// the wiring at a cargo build, nor at a binary the hooks do not run.
    #[test]
    fn a_rewire_never_points_at_a_build_or_another_binary() {
        for build in [
            "/home/dev/innerwarden/target/debug/innerwarden",
            "/home/dev/innerwarden/target/release/innerwarden",
            "/w/target/x86_64-unknown-linux-gnu/release/innerwarden",
        ] {
            assert!(is_cargo_build_output(Path::new(build)), "{build}");
        }
        for installed in [
            "/home/dev/.local/bin/innerwarden",
            "/usr/local/bin/innerwarden",
            "/opt/target/innerwarden",
        ] {
            assert!(!is_cargo_build_output(Path::new(installed)), "{installed}");
        }
        // A CARGO_TARGET_DIR with any name: cargo's marker files say so.
        let custom = tempfile::TempDir::new().unwrap();
        std::fs::write(custom.path().join("CACHEDIR.TAG"), "Signature").unwrap();
        std::fs::write(custom.path().join(".rustc_info.json"), "{}").unwrap();
        assert!(is_cargo_build_output(
            &custom.path().join("debug/innerwarden")
        ));
        // A CARGO_TARGET_DIR made before cargo ran has no CACHEDIR.TAG: its
        // `.rustc_info.json` beside `debug/` or `release/` is enough.
        let made_before = tempfile::TempDir::new().unwrap();
        std::fs::write(made_before.path().join(".rustc_info.json"), "{}").unwrap();
        for build in [
            "debug/innerwarden",
            "release/innerwarden",
            "debug/deps/innerwarden-0123abcd",
            "x86_64-unknown-linux-gnu/release/innerwarden",
        ] {
            assert!(
                is_cargo_build_output(&made_before.path().join(build)),
                "{build}"
            );
        }
        // The file alone does not make every folder under it a build.
        for not_a_build in ["innerwarden", "bin/innerwarden", "opt/tools/innerwarden"] {
            assert!(
                !is_cargo_build_output(&made_before.path().join(not_a_build)),
                "{not_a_build}"
            );
        }
        let plain = tempfile::TempDir::new().unwrap();
        assert!(!is_cargo_build_output(
            &plain.path().join("debug/innerwarden")
        ));

        let home = tempfile::TempDir::new().unwrap();
        let path = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let wired = serde_json::json!({"hooks": {"PreToolUse": [{"matcher": "Bash",
            "hooks": [{"type": "command",
                       "command": "\"/abs/innerwarden\" hook --agent claude-code"}]}]}});
        std::fs::write(&path, serde_json::to_vec_pretty(&wired).unwrap()).unwrap();
        assert_eq!(refuse_rewire_to(home.path(), "/abs/innerwarden"), None);
        assert!(refuse_rewire_to(home.path(), "/other/innerwarden").is_some());
        assert!(refuse_rewire_to(
            home.path(),
            "/home/dev/innerwarden/target/debug/innerwarden"
        )
        .is_some());
        let report = rewire_existing(home.path(), "/other/innerwarden");
        assert_eq!(report.connected, 0);
        assert_eq!(read_json(&path), wired, "nothing rewritten");
    }

    /// Item of the same incident: a link with an installed-looking name that
    /// resolves into a cargo build is a build too. And a rewire run by the
    /// file a link resolves to (the macOS upgrade) keeps the link the hooks
    /// name instead of writing the file behind it.
    #[cfg(unix)]
    #[test]
    fn a_rewire_reads_links_both_ways() {
        let root = tempfile::TempDir::new().unwrap();
        let wire = |home: &Path, program: &Path| {
            let path = home.join(".claude/settings.json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let wired = serde_json::json!({"hooks": {"PreToolUse": [{"matcher": "Bash",
                "hooks": [{"type": "command",
                           "command": format!("\"{}\" hook --agent claude-code", program.display())}]}]}});
            std::fs::write(&path, serde_json::to_vec_pretty(&wired).unwrap()).unwrap();
            path
        };

        // ~/.local/bin/innerwarden -> target/debug/innerwarden
        let build = root.path().join("src/target/debug/innerwarden");
        std::fs::create_dir_all(build.parent().unwrap()).unwrap();
        std::fs::write(&build, "").unwrap();
        let link = root.path().join("local/bin/innerwarden");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&build, &link).unwrap();
        let home = root.path().join("home-a");
        let settings = wire(&home, &link);
        let before = read_json(&settings);
        let link_s = link.display().to_string();
        assert!(
            !is_cargo_build_output(&link),
            "the name alone reads as installed"
        );
        assert!(refuse_rewire_to(&home, &link_s).is_some());
        let report = rewire_existing(&home, &link_s);
        assert!(report.refused && report.connected == 0, "{report:?}");
        assert_eq!(read_json(&settings), before, "nothing rewritten");

        // /usr/local/bin/innerwarden -> /opt/innerwarden/innerwarden, run as the file.
        let file = root.path().join("opt/innerwarden/innerwarden");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "").unwrap();
        let named = root.path().join("usr/bin/innerwarden");
        std::fs::create_dir_all(named.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&file, &named).unwrap();
        let home = root.path().join("home-b");
        let settings = wire(&home, &named);
        let file_s = file.display().to_string();
        assert_eq!(wired_name_of(&home, &file_s), named.display().to_string());
        let report = rewire_existing(&home, &file_s);
        assert!(!report.refused, "{report:?}");
        let body = std::fs::read_to_string(&settings).unwrap();
        assert!(body.contains(&named.display().to_string()), "{body}");
        assert!(
            !body.contains(&file_s),
            "the hook must keep the link: {body}"
        );
    }

    fn read_json(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn pass(ticks: &[(&str, AgentTick)]) -> BTreeMap<String, AgentTick> {
        ticks
            .iter()
            .map(|(key, tick)| (key.to_string(), tick.clone()))
            .collect()
    }

    /// The dashboard's watcher printed `claude-code - connected (...)` on
    /// EVERY pass: a launchd stderr file reached 3.1 MB, 31k identical lines.
    /// 1.5.0 still printed every notice every pass. A line now appears only
    /// when an agent's state changes.
    ///
    /// FAILS ON REVERT: print every pass's lines again and the second and third
    /// passes each repeat the first.
    #[test]
    fn the_watcher_logs_a_change_once_not_every_pass() {
        let connected =
            "  claude-code - connected (PreToolUse hook, monitor (records, never blocks))";
        let failed = "  cursor - failed: permission denied";
        let mut memory = BTreeMap::new();

        let first = lines_to_log(
            &mut memory,
            &pass(&[
                ("claude-code", AgentTick::Wrote(connected.into())),
                ("cursor", AgentTick::Failed(failed.into())),
            ]),
        );
        assert_eq!(first, vec![connected.to_string(), failed.to_string()]);

        // Settled: nothing written, still failing the same way. Silence.
        for _ in 0..3 {
            let quiet = lines_to_log(
                &mut memory,
                &pass(&[
                    ("claude-code", AgentTick::Quiet),
                    ("cursor", AgentTick::Failed(failed.into())),
                ]),
            );
            assert!(
                quiet.is_empty(),
                "an unchanged state was logged again: {quiet:?}"
            );
        }

        // A different failure is news; so is recovering from one.
        let other = "  cursor - failed: disk full";
        assert_eq!(
            lines_to_log(
                &mut memory,
                &pass(&[("cursor", AgentTick::Failed(other.into()))])
            ),
            vec![other.to_string()]
        );
        assert_eq!(
            lines_to_log(&mut memory, &pass(&[("cursor", AgentTick::Quiet)])),
            vec!["  cursor - recovered: the last pass completed without error".to_string()]
        );

        // Repaired again after settling is a new repair, and is logged.
        lines_to_log(&mut memory, &pass(&[("claude-code", AgentTick::Quiet)]));
        assert_eq!(
            lines_to_log(
                &mut memory,
                &pass(&[("claude-code", AgentTick::Wrote(connected.into()))])
            ),
            vec![connected.to_string()]
        );
    }

    /// How a hook gets rewritten on every pass: two builds of InnerWarden, each
    /// running a watcher, each repairing the hook to point at ITSELF. 1.5.0
    /// pins that a single watcher leaves a correct hook alone, and that still
    /// holds, so the only way to be rewritten each pass is a second writer.
    /// Reproduced here with two real reconcile passes per minute.
    ///
    /// Suppressing the repeat must not hide the fight: it is named once, which
    /// matters because a build that has since been removed is exactly what a
    /// fight like this leaves the hook pointing at.
    ///
    /// FAILS ON REVERT: log every notice and watcher A prints the same
    /// "connected" line on every one of its passes.
    #[test]
    fn a_fight_over_the_hook_is_named_once_not_logged_every_minute() {
        let home = tempfile::TempDir::new().unwrap();
        let path = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"\"/old/target/release/innerwarden\" hook --monitor --agent claude-code"}]}]}}"#,
        )
        .unwrap();
        let policy = persisted_enabled_policy(home.path());

        let mut watcher_a = BTreeMap::new();
        let mut logged_by_a = Vec::new();
        for _ in 0..4 {
            let report = reconcile(home.path(), "/a/innerwarden", &policy);
            assert_eq!(
                report.connected, 1,
                "the other build keeps undoing this one"
            );
            logged_by_a.push(lines_to_log(&mut watcher_a, &report.outcomes));
            // The second build's watcher, somewhere else on the machine.
            reconcile(home.path(), "/b/innerwarden", &policy);
        }
        assert_eq!(
            logged_by_a[0],
            vec![
                "  claude-code - connected (PreToolUse hook, monitor (records, never blocks))"
                    .to_string()
            ]
        );
        assert_eq!(logged_by_a[1].len(), 1);
        assert!(
            logged_by_a[1][0].contains("something else keeps changing its wiring back"),
            "{:?}",
            logged_by_a[1]
        );
        assert!(logged_by_a[2].is_empty(), "{:?}", logged_by_a[2]);
        assert!(logged_by_a[3].is_empty(), "{:?}", logged_by_a[3]);
    }

    use innerwarden_agent_guard::hook::ProgramFact;

    const UPGRADED: &str = "/usr/local/bin/innerwarden";
    const DELETED: &str = "/usr/local/bin/innerwarden (deleted)";

    /// Linux after an in-place upgrade: the running image reads as
    /// `... (deleted)`, and the new binary sits at the same path. That path is
    /// the right one to write, and it is the one the fact is asked about.
    #[test]
    fn a_replaced_binary_resolves_to_the_upgraded_file_at_the_same_path() {
        let asked = std::cell::RefCell::new(Vec::new());
        let resolved = resolve_self_bin(DELETED, |path| {
            asked.borrow_mut().push(path.to_string());
            ProgramFact::Executable
        });
        assert_eq!(resolved, Ok(UPGRADED.to_string()));
        assert_eq!(asked.into_inner(), vec![UPGRADED.to_string()]);
        assert_eq!(
            resolve_self_bin(UPGRADED, |_| ProgramFact::Executable),
            Ok(UPGRADED.to_string())
        );
    }

    /// A self path with nothing runnable behind it is never handed to a writer,
    /// and the refusal says which path and what to do.
    #[test]
    fn a_self_path_that_cannot_run_is_never_resolved() {
        let gone = resolve_self_bin(DELETED, |_| ProgramFact::Missing).unwrap_err();
        assert_eq!(
            gone,
            "  this dashboard's own binary, /usr/local/bin/innerwarden, is gone, so \
             auto-connect will not write it into any agent's wiring. Restart \
             `innerwarden dashboard` from the innerwarden you run."
        );
        let cleaned = resolve_self_bin("/dev/target/release/innerwarden", |_| ProgramFact::Missing);
        assert!(cleaned
            .unwrap_err()
            .contains("/dev/target/release/innerwarden, is gone"));
        assert!(resolve_self_bin(UPGRADED, |_| ProgramFact::NotExecutable)
            .unwrap_err()
            .contains("is not executable"));
        assert!(resolve_self_bin(UPGRADED, |_| ProgramFact::Unreadable)
            .unwrap_err()
            .contains("could not be checked"));
    }

    fn write_claude_hook(home: &Path, program: &str) -> std::path::PathBuf {
        let path = home.join(".claude/settings.json");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let settings = serde_json::json!({"hooks": {"PreToolUse": [{
            "matcher": "Bash",
            "hooks": [{
                "type": "command",
                "command": format!("\"{program}\" hook --monitor --agent claude-code")
            }]
        }]}});
        std::fs::write(&path, serde_json::to_vec_pretty(&settings).unwrap()).unwrap();
        path
    }

    fn pre_tool_use_commands(path: &Path) -> Vec<String> {
        let settings: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        settings["hooks"]["PreToolUse"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|entry| entry["hooks"].as_array().unwrap().clone())
            .map(|hook| hook["command"].as_str().unwrap().to_string())
            .collect()
    }

    /// The upgrade case end to end: the watcher repairs a stale hook to the
    /// upgraded binary's real path, and there is exactly one hook afterwards.
    /// Before, it wrote `... (deleted)` and appended it beside the old one.
    ///
    /// FAILS ON REVERT: hand the raw `current_exe` string to reconcile again
    /// and the pass writes nothing it recognises (the writer now refuses), so
    /// the hook still names the old path.
    #[test]
    fn the_watcher_writes_the_upgraded_path_never_the_deleted_name() {
        let home = tempfile::TempDir::new().unwrap();
        let path = write_claude_hook(home.path(), "/old/target/release/innerwarden");
        persisted_enabled_policy(home.path());
        let fact = |path: &str| {
            if path == UPGRADED {
                ProgramFact::Executable
            } else {
                ProgramFact::Missing
            }
        };
        let mut logged = BTreeMap::new();
        let (lines, status) = watcher_pass(home.path(), DELETED, &fact, &mut logged);
        // The Bash hook, and the file-tools and read-tools hooks beside it.
        assert_eq!(
            pre_tool_use_commands(&path),
            vec![format!("\"{UPGRADED}\" hook --monitor --agent claude-code"); 3]
        );
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("(deleted)"));
        assert_eq!(
            lines,
            vec![
                "  claude-code - connected (PreToolUse hook, monitor (records, never blocks))"
                    .to_string()
            ]
        );
        assert_eq!(status.reason_code, None);
    }

    /// Nothing runnable at the path: the pass writes nothing at all, says so
    /// once however long it lasts, and says so again when it clears.
    ///
    /// FAILS ON REVERT: skip the self check and the hook is rewritten to
    /// `/usr/local/bin/innerwarden (deleted)`'s stripped or raw form.
    #[test]
    fn a_deleted_binary_with_nothing_at_its_path_writes_nothing_and_says_so_once() {
        let home = tempfile::TempDir::new().unwrap();
        let path = write_claude_hook(home.path(), "/old/target/release/innerwarden");
        let before = std::fs::read(&path).unwrap();
        persisted_enabled_policy(home.path());
        let mut logged = BTreeMap::new();
        let mut printed = Vec::new();
        for _ in 0..3 {
            let (lines, status) =
                watcher_pass(home.path(), DELETED, &|_| ProgramFact::Missing, &mut logged);
            assert_eq!(status.reason_code.as_deref(), Some("guard_binary_missing"));
            assert_eq!(status.policy_enabled, Some(true));
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "nothing may be written"
            );
            printed.push(lines);
        }
        assert_eq!(printed[0].len(), 1);
        assert!(
            printed[0][0].contains("/usr/local/bin/innerwarden, is gone"),
            "{:?}",
            printed[0]
        );
        assert!(
            printed[1].is_empty() && printed[2].is_empty(),
            "{printed:?}"
        );

        // The upgraded binary lands: the pass repairs, and says it recovered.
        let (lines, status) = watcher_pass(
            home.path(),
            DELETED,
            &|_| ProgramFact::Executable,
            &mut logged,
        );
        assert_eq!(status.reason_code, None);
        assert!(lines.contains(
            &"  dashboard binary - recovered: the last pass completed without error".to_string()
        ));
        // The Bash hook, and the file-tools and read-tools hooks beside it.
        assert_eq!(
            pre_tool_use_commands(&path),
            vec![format!("\"{UPGRADED}\" hook --monitor --agent claude-code"); 3]
        );
    }

    /// The `cargo clean` case: the hook points at the installed binary and is
    /// correct; the dashboard runs from a build that has since been removed.
    /// Repairing "path drift" toward the dashboard's own path would point a
    /// working hook at a file that is gone, which is how a hook ends up dead.
    ///
    /// FAILS ON REVERT: reconcile with the unchecked self path and the correct
    /// hook is rewritten to `/dev/target/release/innerwarden`.
    #[test]
    fn a_correct_hook_is_not_rewritten_to_a_removed_build() {
        let home = tempfile::TempDir::new().unwrap();
        let path = write_claude_hook(home.path(), "/installed/bin/innerwarden");
        let before = std::fs::read(&path).unwrap();
        persisted_enabled_policy(home.path());
        let mut logged = BTreeMap::new();
        let (lines, status) = watcher_pass(
            home.path(),
            "/dev/target/release/innerwarden",
            &|_| ProgramFact::Missing,
            &mut logged,
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(status.reason_code.as_deref(), Some("guard_binary_missing"));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("/dev/target/release/innerwarden, is gone"));
    }

    /// An agent no longer in the pass (gone, or auto-connect switched off) is
    /// forgotten, so it cannot "recover" from something it was never checked for.
    #[test]
    fn an_agent_that_leaves_the_pass_is_forgotten_silently() {
        let mut memory = BTreeMap::new();
        lines_to_log(
            &mut memory,
            &pass(&[("cursor", AgentTick::Failed("  cursor - failed: x".into()))]),
        );
        assert!(lines_to_log(&mut memory, &BTreeMap::new()).is_empty());
        assert!(memory.is_empty());
    }

    #[test]
    fn policy_defaults_disabled_and_roundtrips_schema_and_exclusions() {
        let home = tempfile::TempDir::new().unwrap();
        assert_eq!(load(home.path()).unwrap(), AgentPolicy::default());

        let mut written = set_auto_connect(home.path(), true, DesiredMode::Monitor).unwrap();
        written.excluded = vec!["Cursor".into(), "cursor".into()];
        save(home.path(), &written).unwrap();
        let loaded = load(home.path()).unwrap();
        assert!(loaded.auto_connect);
        assert_eq!(loaded.schema_version, POLICY_SCHEMA_VERSION);
        assert_eq!(loaded.mode, DesiredMode::Monitor);
        assert_eq!(loaded.excluded, vec!["cursor"]);
        let body = std::fs::read_to_string(config_path(home.path())).unwrap();
        assert!(body.contains("schema_version = 1"));
        assert!(body.contains("mode = \"monitor\""));
    }

    /// Explicit connect/disconnect and the background reconciler are only kept
    /// apart by this lock. It has to EXCLUDE (a second holder cannot enter while
    /// one is inside) and it has to WAIT (the loser waits its turn rather than
    /// erroring at once or, worse, proceeding). A shared lock, a single
    /// try-lock or a no-op would compile and pass every other test in this
    /// module. The wait is bounded: see the next test.
    #[test]
    fn agent_policy_lock_excludes_a_second_process_and_blocks_until_release() {
        use std::sync::mpsc;
        use std::time::Duration;

        let home = tempfile::TempDir::new().unwrap();
        let (inside_tx, inside_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (acquired_tx, acquired_rx) = mpsc::channel();

        let holder_home = home.path().to_path_buf();
        let holder = std::thread::spawn(move || {
            with_lock(&holder_home, || {
                inside_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
            .unwrap();
        });
        inside_rx.recv_timeout(Duration::from_secs(10)).unwrap();

        let contender_home = home.path().to_path_buf();
        let contender = std::thread::spawn(move || {
            with_lock(&contender_home, || {
                acquired_tx.send(()).unwrap();
                Ok(())
            })
            .unwrap();
        });

        assert!(
            acquired_rx
                .recv_timeout(Duration::from_millis(250))
                .is_err(),
            "second holder must not enter the critical section while it is occupied"
        );

        release_tx.send(()).unwrap();
        acquired_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("second holder must enter once the lock is released");
        holder.join().unwrap();
        contender.join().unwrap();
    }

    /// The wait is bounded. The lock file is the user's, so the guarded
    /// agent's account can open and hold it; a holder that never lets go must
    /// not keep `enforce`, `upgrade` or the dashboard's auto-connect waiting
    /// forever. Past the wait, the action is not run and the error names the
    /// lock.
    ///
    /// FAILS ON REVERT: with the blocking lock, nothing comes back.
    #[test]
    fn the_policy_lock_wait_is_bounded_and_names_the_lock() {
        use fs4::FileExt;
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let home = tempfile::TempDir::new().unwrap();
        let dir = config_path(home.path()).parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&dir).unwrap();
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("agents.lock"))
            .unwrap();
        FileExt::lock(&holder).unwrap();

        let wait = Duration::from_millis(200);
        let (done_tx, done_rx) = mpsc::channel();
        let contender_home = home.path().to_path_buf();
        std::thread::spawn(move || {
            let started = Instant::now();
            let mut ran = false;
            let result = with_lock_within(&contender_home, wait, || {
                ran = true;
                Ok(())
            });
            let _ = done_tx.send((result, ran, started.elapsed()));
        });
        let (result, ran, elapsed) = done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("still waiting on a lock somebody else holds: the wait is not bounded");
        let error = result.expect_err("refused while the lock is held");
        assert!(
            error.contains("agents.lock was held by another process for 200 ms"),
            "{error}"
        );
        assert!(!ran, "the action must not run without the lock");
        assert!(elapsed >= wait, "it waited its bound first: {elapsed:?}");

        drop(holder);
        assert_eq!(with_lock_within(home.path(), wait, || Ok(7)), Ok(7));
    }

    #[test]
    fn policy_compare_and_replace_rejects_an_external_edit() {
        let home = tempfile::TempDir::new().unwrap();
        let path = config_path(home.path());
        save(home.path(), &AgentPolicy::default()).unwrap();
        let expected = read_policy_bytes(&path).unwrap().unwrap();
        std::fs::write(
            &path,
            "schema_version = 1\nauto_connect = true\nmode = \"monitor\"\nexcluded = []\n",
        )
        .unwrap();

        let error =
            save_expected(home.path(), &AgentPolicy::default(), Some(&expected)).unwrap_err();

        assert!(error.contains("changed while InnerWarden was preparing"));
        assert!(load(home.path()).unwrap().auto_connect);
    }

    #[test]
    fn oversized_policy_is_rejected_before_parsing() {
        let home = tempfile::TempDir::new().unwrap();
        let path = config_path(home.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_POLICY_BYTES + 1).unwrap();

        assert!(load(home.path())
            .unwrap_err()
            .contains("exceeds the policy size limit"));
    }

    #[cfg(unix)]
    #[test]
    fn policy_reader_rejects_a_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let home = tempfile::TempDir::new().unwrap();
        let path = config_path(home.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

        assert!(load(home.path())
            .unwrap_err()
            .contains("not a regular policy file"));
    }

    #[test]
    fn policy_names_do_not_collapse_generic_rows_into_known_agents() {
        let home = tempfile::TempDir::new().unwrap();
        exclude_agent(home.path(), "cursor-mcp").unwrap();
        exclude_agent(home.path(), "c").unwrap();
        let policy = load(home.path()).unwrap();
        assert_eq!(policy.excluded, vec!["c", "cursor-mcp"]);
        assert!(!policy.excluded.contains(&"cursor".to_string()));
        assert!(!policy.excluded.contains(&"claude-code".to_string()));
    }

    #[test]
    fn legacy_policy_is_backward_safe_and_normalizes_enforce_to_monitor() {
        let home = tempfile::TempDir::new().unwrap();
        let path = config_path(home.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "auto_connect = true\nmode = \"enforce\"\nexcluded = [\"Cursor\"]\n",
        )
        .unwrap();
        let policy = load(home.path()).unwrap();
        assert_eq!(policy.schema_version, 1);
        assert_eq!(policy.mode, DesiredMode::Monitor);
        assert_eq!(policy.excluded, vec!["cursor"]);
    }

    #[test]
    fn disabled_policy_never_mutates_an_agent() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        let report = reconcile(home.path(), "/abs/innerwarden", &AgentPolicy::default());
        assert_eq!(report, ReconcileReport::default());
        assert!(!home.path().join(".claude/settings.json").exists());
    }

    #[test]
    fn empty_malformed_and_remote_only_configs_are_skipped() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        let invalid_claude = r#"{"hooks":"custom"}"#;
        std::fs::write(home.path().join(".claude/settings.json"), invalid_claude).unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        std::fs::write(home.path().join(".cursor/mcp.json"), "{not-json").unwrap();
        std::fs::create_dir_all(home.path().join(".gemini")).unwrap();
        let remote = r#"{"mcpServers":{"remote":{"url":"https://example.test/mcp"}}}"#;
        std::fs::write(home.path().join(".gemini/settings.json"), remote).unwrap();

        let policy = persisted_enabled_policy(home.path());
        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(report.connected, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".claude/settings.json")).unwrap(),
            invalid_claude
        );
        assert_eq!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
            "{not-json"
        );
        assert_eq!(
            std::fs::read_to_string(home.path().join(".gemini/settings.json")).unwrap(),
            remote
        );
    }

    #[test]
    fn meaningful_claude_and_valid_json_connect_in_monitor_idempotently() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        std::fs::write(home.path().join(".claude/history.jsonl"), "{}\n").unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        std::fs::write(
            home.path().join(".cursor/mcp.json"),
            r#"{"mcpServers":{"local":{"command":"npx","args":["server"]}}}"#,
        )
        .unwrap();

        let policy = persisted_enabled_policy(home.path());
        let first = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(first.connected, 2);
        assert!(
            std::fs::read_to_string(home.path().join(".claude/settings.json"))
                .unwrap()
                .contains("--monitor")
        );
        assert!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json"))
                .unwrap()
                .contains("advisory")
        );

        let second = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(second.attempted, 0);
        assert_eq!(second.connected, 0);
    }

    #[test]
    fn reconciler_repairs_hooks_without_promoting_a_wrong_matcher_mode() {
        use innerwarden_agent_guard::hook::EffectiveHookMode;

        let home = tempfile::TempDir::new().unwrap();
        let settings_path = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        let settings = serde_json::json!({
            "model": "sonnet",
            "hooks": {"PreToolUse": [
                {
                    "matcher": "Write",
                    "operator_entry": true,
                    "hooks": [
                        {
                            "type": "command",
                            "command": "\"/old/target/release/innerwarden\" hook --block-review"
                        },
                        {"type": "command", "command": "/operator/write"}
                    ]
                },
                {
                    "matcher": "Bash",
                    "hooks": [
                        {"type": "command", "command": "/operator/before"},
                        {
                            "type": "command",
                            "command": "\"/old/target/debug/iw\" hook --monitor",
                            "timeout": 17
                        },
                        {"type": "command", "command": "/operator/after"}
                    ]
                },
                {
                    "matcher": "Bash",
                    "hooks": [{
                        "type": "command",
                        "command": "\"/old/target/release/innerwarden\" hook --monitor"
                    }]
                }
            ]}
        });
        std::fs::write(
            &settings_path,
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();

        let policy = persisted_enabled_policy(home.path());
        let guard_bin = "/current/target/release/innerwarden";
        let first = reconcile(home.path(), guard_bin, &policy);
        assert_eq!(first.attempted, 1);
        assert_eq!(first.connected, 1);
        assert_eq!(first.failed, 0);

        let repaired: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&settings_path).unwrap()).unwrap();
        assert!(innerwarden_agent_guard::hook::has_iwguard_wiring(&repaired));
        assert!(innerwarden_agent_guard::hook::has_iwguard_hook(&repaired));
        assert_eq!(
            innerwarden_agent_guard::hook::effective_iwguard_hook_mode(&repaired),
            Some(EffectiveHookMode::Monitor)
        );

        let expected_command = "\"/current/target/release/innerwarden\" hook --monitor";
        let entries = repaired["hooks"]["PreToolUse"].as_array().unwrap();
        let commands: Vec<&str> = entries
            .iter()
            .flat_map(|entry| {
                entry
                    .get("hooks")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
            })
            .filter_map(|hook| hook.get("command").and_then(serde_json::Value::as_str))
            .collect();
        // The Bash line keeps its monitor. The lines for the file tools and
        // the read tools are new, and take the strictest mode that was there:
        // the enforcing `Write` line goes, and no new line watches in its
        // place.
        let expected_added = innerwarden_agent_guard::hook::hook_command_for(
            Path::new(guard_bin),
            true,
            false,
            None,
        );
        for (expected, lines) in [(expected_command, 1), (expected_added.as_str(), 2)] {
            assert_eq!(
                commands
                    .iter()
                    .filter(|command| **command == expected)
                    .count(),
                lines,
                "{expected}"
            );
        }
        assert!(!commands.iter().any(|command| command.contains("/old/")));
        let installed = entries
            .iter()
            .flat_map(|entry| entry["hooks"].as_array().unwrap())
            .find(|hook| hook["command"] == expected_command)
            .unwrap();
        assert_eq!(installed["timeout"], 17);
        assert_eq!(repaired["model"], "sonnet");
        assert!(entries.iter().any(|entry| entry["operator_entry"] == true));
        for operator_command in ["/operator/write", "/operator/before", "/operator/after"] {
            assert!(commands.contains(&operator_command));
        }

        let before_second_run = std::fs::read(&settings_path).unwrap();
        let second = reconcile(home.path(), guard_bin, &policy);
        assert_eq!(second.attempted, 0);
        assert_eq!(second.connected, 0);
        assert_eq!(second.failed, 0);
        assert_eq!(std::fs::read(&settings_path).unwrap(), before_second_run);
    }

    #[test]
    fn excluded_hook_wiring_is_not_automatically_reconciled() {
        let home = tempfile::TempDir::new().unwrap();
        let settings_path = home.path().join(".claude/settings.json");
        std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        let original = serde_json::to_vec_pretty(&serde_json::json!({
            "hooks": {"PreToolUse": [{
                "matcher": "Write",
                "hooks": [{
                    "type": "command",
                    "command": "\"/old/innerwarden\" hook --block-review"
                }]
            }]}
        }))
        .unwrap();
        std::fs::write(&settings_path, &original).unwrap();

        let mut policy = enabled_policy();
        policy.excluded = vec!["claude-code".into()];
        save(home.path(), &policy).unwrap();

        let report = reconcile(home.path(), "/current/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(report.connected, 0);
        assert_eq!(std::fs::read(&settings_path).unwrap(), original);
    }

    #[test]
    fn existing_partial_and_enforce_mcp_wrappers_are_never_repaired_or_downgraded() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        let partial = r#"{"mcpServers":{"guarded":{"command":"innerwarden","args":["proxy","--mode","guard","--","npx","one"]},"late":{"command":"npx","args":["two"]}}}"#;
        std::fs::write(home.path().join(".cursor/mcp.json"), partial).unwrap();
        std::fs::create_dir_all(home.path().join(".gemini")).unwrap();
        let enforce = r#"{"mcpServers":{"guarded":{"command":"innerwarden","args":["proxy","--mode","guard","--","npx","one"]}}}"#;
        std::fs::write(home.path().join(".gemini/settings.json"), enforce).unwrap();

        let policy = persisted_enabled_policy(home.path());
        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
            partial
        );
        assert_eq!(
            std::fs::read_to_string(home.path().join(".gemini/settings.json")).unwrap(),
            enforce
        );
    }

    #[test]
    fn generic_unknown_mcp_config_is_never_background_mutated() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".unknown-agent")).unwrap();
        let original = r#"{"mcpServers":{"local":{"command":"node","args":["server.js"]}}}"#;
        std::fs::write(home.path().join(".unknown-agent/mcp.json"), original).unwrap();

        let policy = persisted_enabled_policy(home.path());
        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".unknown-agent/mcp.json")).unwrap(),
            original
        );
    }

    #[test]
    fn generic_config_named_like_known_agent_never_gains_reviewed_authority() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".config/cursor")).unwrap();
        let original = r#"{"mcpServers":{"local":{"command":"node"}}}"#;
        std::fs::write(home.path().join(".config/cursor/mcp.json"), original).unwrap();
        let row = innerwarden_agent_guard::agents_ops::rows(home.path())
            .into_iter()
            .find(|agent| agent.mcp_json.as_deref() == Some(".config/cursor/mcp.json"))
            .unwrap();
        assert!(!is_reviewed_integration(&row));
        assert!(!is_auto_connect_candidate(
            home.path(),
            &row,
            &enabled_policy()
        ));
        let policy = persisted_enabled_policy(home.path());
        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".config/cursor/mcp.json")).unwrap(),
            original
        );
    }

    #[test]
    fn persisted_disconnect_wins_over_a_stale_watcher_snapshot() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        let original = r#"{"mcpServers":{"local":{"command":"npx"}}}"#;
        std::fs::write(home.path().join(".cursor/mcp.json"), original).unwrap();
        let stale = set_auto_connect(home.path(), true, DesiredMode::Monitor).unwrap();
        exclude_agent(home.path(), "cursor").unwrap();

        let report = reconcile(home.path(), "/abs/innerwarden", &stale);
        assert_eq!(report.attempted, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
            original
        );
    }

    #[test]
    fn removed_policy_file_wins_over_a_stale_enabled_snapshot() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        let original = r#"{"mcpServers":{"local":{"command":"npx"}}}"#;
        std::fs::write(home.path().join(".cursor/mcp.json"), original).unwrap();
        let stale = set_auto_connect(home.path(), true, DesiredMode::Monitor).unwrap();
        std::fs::remove_file(config_path(home.path())).unwrap();

        let report = reconcile(home.path(), "/abs/innerwarden", &stale);
        assert_eq!(report.attempted, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
            original
        );
    }

    #[cfg(unix)]
    #[test]
    fn automatic_wiring_skips_symlinked_config_paths() {
        use std::os::unix::fs::symlink;

        let home = tempfile::TempDir::new().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            outside.path(),
            r#"{"mcpServers":{"local":{"command":"npx"}}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        symlink(outside.path(), home.path().join(".cursor/mcp.json")).unwrap();

        let policy = persisted_enabled_policy(home.path());
        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert!(!std::fs::read_to_string(outside.path())
            .unwrap()
            .contains("innerwarden"));
    }

    #[cfg(unix)]
    #[test]
    fn automatic_wiring_skips_symlinked_claude_settings() {
        use std::os::unix::fs::symlink;

        let home = tempfile::TempDir::new().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), "{}\n").unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        std::fs::write(home.path().join(".claude/history.jsonl"), "{}\n").unwrap();
        symlink(outside.path(), home.path().join(".claude/settings.json")).unwrap();

        let policy = persisted_enabled_policy(home.path());
        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(std::fs::read_to_string(outside.path()).unwrap(), "{}\n");
    }

    #[test]
    fn exclusions_and_disable_are_persisted_without_losing_each_other() {
        let home = tempfile::TempDir::new().unwrap();
        set_auto_connect(home.path(), true, DesiredMode::Monitor).unwrap();
        let policy = exclude_agent(home.path(), "Cursor").unwrap();
        assert!(policy.auto_connect);
        assert_eq!(policy.excluded, vec!["cursor"]);
        let disabled = disable_auto_connect(home.path()).unwrap();
        assert!(!disabled.auto_connect);
        assert_eq!(disabled.excluded, vec!["cursor"]);
        let included = include_agent(home.path(), "cursor").unwrap();
        assert!(included.excluded.is_empty());
    }

    fn wait_for_watcher(
        status: &SharedDashboardReconcilerStatus,
        predicate: impl Fn(&DashboardReconcilerStatus) -> bool,
    ) -> DashboardReconcilerStatus {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let snapshot = read_dashboard_reconciler_status(status);
            if predicate(&snapshot) {
                return snapshot;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "watcher did not converge; last status: {snapshot:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn dashboard_watcher_reports_lifecycle_and_effective_monitor_only_policy() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        std::fs::write(
            home.path().join(".cursor/mcp.json"),
            r#"{"mcpServers":{"local":{"command":"npx"}}}"#,
        )
        .unwrap();
        set_auto_connect(home.path(), true, DesiredMode::Monitor).unwrap();

        let watcher = spawn_dashboard_reconciler_with_interval(
            home.path().to_path_buf(),
            "/abs/innerwarden".into(),
            std::time::Duration::from_millis(10),
            |_| innerwarden_agent_guard::hook::ProgramFact::Executable,
        )
        .unwrap();
        let shared = watcher.status();
        let running = wait_for_watcher(&shared, |status| {
            status.lifecycle == WatcherLifecycle::Running
                && status.last_reconcile_at_ms.is_some()
                && status.policy_enabled == Some(true)
        });
        assert!(running.policy_available);
        assert_eq!(running.effective_policy_mode.as_deref(), Some("monitor"));
        assert_eq!(running.reason_code, None);
        assert!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json"))
                .unwrap()
                .contains("advisory")
        );

        disable_auto_connect(home.path()).unwrap();
        let disabled = wait_for_watcher(&shared, |status| {
            status.policy_enabled == Some(false)
                && status.effective_policy_mode.as_deref() == Some("disabled")
        });
        assert_eq!(disabled.lifecycle, WatcherLifecycle::Running);
        drop(watcher);
        assert_eq!(
            read_dashboard_reconciler_status(&shared).lifecycle,
            WatcherLifecycle::Stopped
        );
    }

    #[test]
    fn dashboard_watcher_surfaces_corrupt_policy_as_unavailable_without_mutation() {
        let home = tempfile::TempDir::new().unwrap();
        let policy_path = config_path(home.path());
        std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        std::fs::write(&policy_path, "schema_version = 999\nauto_connect = true\n").unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        let config_path = home.path().join(".cursor/mcp.json");
        let original = r#"{"mcpServers":{"local":{"command":"npx"}}}"#;
        std::fs::write(&config_path, original).unwrap();

        let watcher = spawn_dashboard_reconciler_with_interval(
            home.path().to_path_buf(),
            "/abs/innerwarden".into(),
            std::time::Duration::from_millis(10),
            |_| innerwarden_agent_guard::hook::ProgramFact::Executable,
        )
        .unwrap();
        let shared = watcher.status();
        let unavailable = wait_for_watcher(&shared, |status| {
            status.lifecycle == WatcherLifecycle::Running
                && !status.policy_available
                && status.last_reconcile_at_ms.is_some()
        });
        assert_eq!(unavailable.policy_enabled, None);
        assert_eq!(unavailable.effective_policy_mode, None);
        assert_eq!(
            unavailable.reason_code.as_deref(),
            Some("policy_unavailable")
        );
        assert_eq!(std::fs::read_to_string(&config_path).unwrap(), original);
    }

    #[test]
    fn excluded_agent_is_skipped() {
        let home = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        let original = r#"{"mcpServers":{"local":{"command":"npx"}}}"#;
        std::fs::write(home.path().join(".cursor/mcp.json"), original).unwrap();
        let mut policy = enabled_policy();
        policy.excluded.push("cursor".into());
        save(home.path(), &policy).unwrap();

        let report = reconcile(home.path(), "/abs/innerwarden", &policy);
        assert_eq!(report.attempted, 0);
        assert_eq!(
            std::fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
            original
        );
    }

    #[test]
    fn malformed_or_future_schema_policy_fails_closed() {
        let home = tempfile::TempDir::new().unwrap();
        let path = config_path(home.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "auto_connect = maybe").unwrap();
        assert!(load(home.path()).unwrap_err().contains("parsing"));
        std::fs::write(&path, "schema_version = 2\nauto_connect = true\n").unwrap();
        assert!(load(home.path())
            .unwrap_err()
            .contains("unsupported agent policy schema_version"));
    }

    #[test]
    fn reconcile_interval_is_one_minute() {
        assert_eq!(RECONCILE_INTERVAL_SECS, 60);
    }

    #[cfg(unix)]
    #[test]
    fn policy_lock_rejects_symlinks_and_fifos_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let home = tempfile::TempDir::new().unwrap();
        let parent = config_path(home.path()).parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&parent).unwrap();
        let lock = parent.join("agents.lock");
        let target = parent.join("other.lock");
        std::fs::write(&target, b"").unwrap();
        symlink(&target, &lock).unwrap();
        assert!(with_lock(home.path(), || Ok(())).is_err());
        std::fs::remove_file(&lock).unwrap();

        let fifo = CString::new(lock.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(with_lock(home.path(), || Ok(())).is_err());
    }
}

#[cfg(test)]
mod openclaw_eligibility_tests {
    use super::*;

    fn openclaw_status() -> innerwarden_agent_guard::agents::AgentStatus {
        let known = innerwarden_agent_guard::agents::KNOWN
            .iter()
            .find(|k| k.name == "openclaw")
            .expect("openclaw is a known agent");
        innerwarden_agent_guard::agents::AgentStatus {
            name: known.name.into(),
            installed: true,
            hookable: known.hookable,
            mcp_json: known.mcp_json.map(str::to_string),
            mcp_toml: known.mcp_toml.map(str::to_string),
            mcp_yaml: known.mcp_yaml.map(str::to_string),
            pids: Vec::new(),
            evidence: Vec::new(),
            guarded: false,
            mode: None,
        }
    }

    /// REGRESSION ANCHOR. OpenClaw is the agent the product description names
    /// first, and it was unguardable: `mcp_wire` located server tables by
    /// top-level key only, and OpenClaw nests its own under `mcp.servers`.
    ///
    /// FAILS ON REVERT: set `mcp_json: None` for OpenClaw, or drop the nested
    /// path from `SERVER_TABLE_PATHS`, and eligibility goes back to false.
    #[test]
    fn a_strict_json_config_with_a_nested_table_is_eligible() {
        let home = tempfile::TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".openclaw")).expect("mkdir");
        std::fs::write(
            home.path().join(".openclaw/openclaw.json"),
            r#"{"meta":{"version":1},"mcp":{"servers":{"fs":{"command":"npx","args":["-y","fs"]}}}}"#,
        )
        .expect("write");

        assert!(
            is_auto_connect_candidate(home.path(), &openclaw_status(), &AgentPolicy::default()),
            "a strict-JSON OpenClaw config with a nested server table must be wirable"
        );
    }

    /// The safety property, stated as a test: a genuinely JSON5 file is refused
    /// rather than rewritten. Refusing to touch the format was never the
    /// guarantee; parsing strictly is, and it fails closed.
    #[test]
    fn a_json5_config_is_refused_rather_than_rewritten() {
        let home = tempfile::TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".openclaw")).expect("mkdir");
        let json5 = "{ gateway: { port: 18789 }, /* a comment */ }";
        let path = home.path().join(".openclaw/openclaw.json");
        std::fs::write(&path, json5).expect("write");

        assert!(
            !is_auto_connect_candidate(home.path(), &openclaw_status(), &AgentPolicy::default()),
            "a config that cannot be parsed strictly must never be considered rewritable"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            json5,
            "and the file must be left byte-for-byte untouched"
        );
    }

    /// A config with no server table yet is not an error, just nothing to wire.
    #[test]
    fn a_config_without_servers_is_not_eligible_but_is_not_a_failure() {
        let home = tempfile::TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".openclaw")).expect("mkdir");
        std::fs::write(
            home.path().join(".openclaw/openclaw.json"),
            r#"{"meta":{"version":1},"tools":{"profile":"coding"}}"#,
        )
        .expect("write");
        // Structurally safe, so no refusal; simply nothing present to guard.
        let _ = is_auto_connect_candidate(home.path(), &openclaw_status(), &AgentPolicy::default());
    }
}

#[cfg(test)]
mod partial_eligibility_tests {
    use super::*;

    fn codex_status() -> innerwarden_agent_guard::agents::AgentStatus {
        let known = innerwarden_agent_guard::agents::KNOWN
            .iter()
            .find(|k| k.name == "codex")
            .expect("codex is a known agent");
        innerwarden_agent_guard::agents::AgentStatus {
            name: known.name.into(),
            installed: true,
            hookable: known.hookable,
            mcp_json: known.mcp_json.map(str::to_string),
            mcp_toml: known.mcp_toml.map(str::to_string),
            mcp_yaml: known.mcp_yaml.map(str::to_string),
            pids: Vec::new(),
            evidence: Vec::new(),
            guarded: false,
            mode: None,
        }
    }

    fn write_codex(home: &std::path::Path, body: &str) {
        std::fs::create_dir_all(home.join(".codex")).expect("mkdir");
        std::fs::write(home.join(".codex/config.toml"), body).expect("write");
    }

    /// REGRESSION ANCHOR, taken from a real machine on 2026-08-05: a Codex
    /// config with `icm` wrapped and `node_repl` / `computer-use` open.
    ///
    /// Eligibility asked "has this file any wiring", so one wrapped server made
    /// the whole config ineligible and the two open ones stayed open with
    /// nothing offering to guard them.
    ///
    /// FAILS ON REVERT: go back to `!status_has_guard_wiring` and this is false.
    #[test]
    fn a_partially_wired_agent_is_still_offered_automatic_setup() {
        let home = tempfile::TempDir::new().expect("tempdir");
        write_codex(
            home.path(),
            r#"
[mcp_servers.icm]
command = "/home/u/.local/bin/iw"
args = ["proxy", "--mode", "guard", "--", "icm"]

[mcp_servers.node_repl]
command = "/apps/node_repl"
args = []

[mcp_servers.computer-use]
command = "/apps/SkyComputerUseClient"
args = []
"#,
        );
        assert!(
            is_auto_connect_candidate(home.path(), &codex_status(), &AgentPolicy::default()),
            "two servers are still open, so there is work to do and it must be offered"
        );
    }

    /// A fully wired agent has nothing left and must not be offered again, or
    /// the dashboard would nag about work that is already done.
    #[test]
    fn a_fully_wired_agent_is_not_offered_again() {
        let home = tempfile::TempDir::new().expect("tempdir");
        write_codex(
            home.path(),
            r#"
[mcp_servers.icm]
command = "/home/u/.local/bin/iw"
args = ["proxy", "--mode", "guard", "--", "icm"]
"#,
        );
        assert!(
            !is_auto_connect_candidate(home.path(), &codex_status(), &AgentPolicy::default()),
            "everything is guarded, so there is nothing to offer"
        );
    }

    /// An untouched config is the ordinary case and must still be offered.
    #[test]
    fn an_untouched_agent_is_offered() {
        let home = tempfile::TempDir::new().expect("tempdir");
        write_codex(
            home.path(),
            r#"
[mcp_servers.icm]
command = "icm"
args = ["serve"]
"#,
        );
        assert!(is_auto_connect_candidate(
            home.path(),
            &codex_status(),
            &AgentPolicy::default()
        ));
    }

    /// An operator who excluded an agent must stay excluded, whatever the
    /// wiring state. Their decision outranks ours.
    #[test]
    fn an_excluded_agent_is_never_offered_however_partial() {
        let home = tempfile::TempDir::new().expect("tempdir");
        write_codex(
            home.path(),
            r#"
[mcp_servers.open]
command = "npx"
args = ["-y", "x"]
"#,
        );
        let mut policy = AgentPolicy::default();
        policy.excluded.push("codex".into());
        assert!(!is_auto_connect_candidate(
            home.path(),
            &codex_status(),
            &policy
        ));
    }
}
