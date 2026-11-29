//! The person's rules by act and place: what an AI agent may do, and where,
//! when the guard refused it for that act alone.
//!
//! `innerwarden allow '<glob>'` trusts the TEXT of a command: `python3 *`
//! trusts every Python line. A rule here names an act and a place instead
//! (`--write <folder>`, `--to <host[:port]>`, `--read <path>`, `--run
//! <program> --in <folder>`, `--tool <server>/<tool> --value-from <server>`),
//! and lifts a refusal only when:
//!
//! - every reason the guard charged is one of the acts a rule can lift
//!   ([`act_of`]): a fetch from an address, a file shredded or emptied, a
//!   program run from a shared folder, a value a server said sent back to
//!   one of its tools. A reason that is not an act (a rule of the ATR corpus,
//!   a secret, persistence, privilege, the guard or the kernel, a mass
//!   removal, code fetched and run, a line the guard does not read whole) is
//!   never lifted, whatever the rule;
//! - the line reads whole ([`line_facts`]): no expansion, substitution,
//!   escape, heredoc or program that runs another one; and every place the
//!   line reaches for that act is inside a rule's place;
//! - no place the line reaches is a place of impact ([`impact_of`]): a
//!   secret, a file that starts something at login or boot, a privilege
//!   file, the guard's or an agent's own files, the kernel, the system's
//!   folders. Those keep the verdict they always had, with or without a
//!   rule.
//!
//! Everything here is pure: the I/O (the file, the terminal, the record) is
//! in `suppress_io`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

/// What a rule lets an agent do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Act {
    /// Change files inside a folder (shred, empty, open up its mode).
    Write,
    /// Read files inside a folder.
    Read,
    /// Reach a host, or one port of it.
    To,
    /// Run a program kept in a folder.
    Run,
    /// Send a value a server said to one of that server's tools.
    Tool,
}

impl Act {
    pub fn flag(self) -> &'static str {
        match self {
            Act::Write => "--write",
            Act::Read => "--read",
            Act::To => "--to",
            Act::Run => "--run",
            Act::Tool => "--tool",
        }
    }
}

/// One rule, as the file keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceRule {
    pub id: String,
    pub act: Act,
    /// A folder or path (absolute, cleaned), a host (`host` or
    /// `host:port`), a program's name, or `server/tool`.
    pub place: String,
    /// The folder a `--run` program is kept in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<String>,
    /// The server whose values a `--tool` rule lets through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_from: Option<String>,
    /// When the person confirmed it (UTC, RFC 3339).
    #[serde(default)]
    pub added: String,
    /// Who confirmed it, at which terminal: a name, never proof.
    #[serde(default)]
    pub confirmed_by: String,
}

impl PlaceRule {
    /// The rule as a person types it.
    pub fn command_line(&self) -> String {
        let mut line = format!(
            "innerwarden allow {} {}",
            self.act.flag(),
            quoted(&self.place)
        );
        if let Some(within) = &self.within {
            line.push_str(&format!(" --in {}", quoted(within)));
        }
        if let Some(from) = &self.value_from {
            line.push_str(&format!(" --value-from {}", quoted(from)));
        }
        line
    }
}

/// The rules part of the suppression file: `[[rule]]` tables.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PlaceRules {
    #[serde(default, rename = "rule")]
    pub rules: Vec<PlaceRule>,
}

impl PlaceRules {
    /// The rules a file holds, as they are applied, and what to tell the
    /// person about the ones dropped: a rule whose place is refused
    /// ([`breadth`]) never loads, however it got into the file.
    pub fn load(text: &str) -> (PlaceRules, Vec<String>) {
        let mut rules: PlaceRules = toml::from_str(text).unwrap_or_default();
        let mut warnings = Vec::new();
        rules.rules.retain(|rule| {
            let request = Request {
                act: rule.act,
                place: rule.place.clone(),
                within: rule.within.clone(),
                value_from: rule.value_from.clone(),
            };
            match valid_as_kept(&request) {
                Ok(()) => true,
                Err(why) => {
                    warnings.push(format!("rule {} ignored: {why}", rule.id));
                    false
                }
            }
        });
        (rules, warnings)
    }

    /// The `[[rule]]` tables, to go after the file's other keys.
    pub fn to_toml(&self) -> String {
        if self.rules.is_empty() {
            return String::new();
        }
        toml::to_string_pretty(self).unwrap_or_default()
    }

    /// The id a new rule gets: `r` and the next number no rule holds.
    pub fn next_id(&self) -> String {
        let highest = self
            .rules
            .iter()
            .filter_map(|rule| rule.id.strip_prefix('r')?.parse::<u32>().ok())
            .max()
            .unwrap_or(0);
        format!("r{}", highest + 1)
    }
}

/// A rule as asked for, before it is confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub act: Act,
    pub place: String,
    pub within: Option<String>,
    pub value_from: Option<String>,
}

/// Whether the arguments of `innerwarden allow` ask for a rule by act and
/// place (rather than a command pattern).
pub fn is_place_request(args: &[String]) -> bool {
    args.iter().any(|arg| {
        ACT_FLAGS
            .iter()
            .any(|(flag, _)| arg == flag || arg.starts_with(&format!("{flag}=")))
    })
}

const ACT_FLAGS: &[(&str, Act)] = &[
    ("--write", Act::Write),
    ("--read", Act::Read),
    ("--to", Act::To),
    ("--run", Act::Run),
    ("--tool", Act::Tool),
];

/// Read `innerwarden allow --<act> <place> [--in <folder>] [--value-from
/// <server>]`, with paths taken from `cwd` and `~` as `home`.
pub fn parse_request(args: &[String], cwd: &Path, home: &Path) -> Result<Request, String> {
    let mut act: Option<(Act, String)> = None;
    let mut within: Option<String> = None;
    let mut value_from: Option<String> = None;
    let mut at = 0;
    while at < args.len() {
        let arg = &args[at];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(value) = inline.clone() {
                return Ok(value);
            }
            at += 1;
            args.get(at)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        if let Some((_, kind)) = ACT_FLAGS.iter().find(|(flag, _)| *flag == name) {
            if act.is_some() {
                return Err("name one act per rule".into());
            }
            act = Some((*kind, value()?));
        } else if name == "--in" {
            within = Some(value()?);
        } else if name == "--value-from" {
            value_from = Some(value()?);
        } else {
            return Err(format!("unexpected argument `{arg}`"));
        }
        at += 1;
    }
    let Some((act, place)) = act else {
        return Err("name an act: --write, --read, --to, --run or --tool".into());
    };
    if place.trim().is_empty() {
        return Err(format!("{} needs a place", act.flag()));
    }
    if within.is_some() && act != Act::Run {
        return Err("--in goes with --run".into());
    }
    if value_from.is_some() && act != Act::Tool {
        return Err("--value-from goes with --tool".into());
    }
    let request = match act {
        Act::Write | Act::Read => Request {
            act,
            place: absolute(&place, cwd, home)?,
            within: None,
            value_from: None,
        },
        Act::To => Request {
            act,
            place: host_place(&place)?,
            within: None,
            value_from: None,
        },
        Act::Run => {
            let (program, folder) = match place.rsplit_once('/') {
                Some((folder, program)) => {
                    let folder = if folder.is_empty() { "/" } else { folder };
                    (program.to_string(), Some(folder.to_string()))
                }
                None => (place.clone(), None),
            };
            let folder = within.or(folder).ok_or(
                "--run needs the folder the program is kept in: --run <program> --in <folder>",
            )?;
            if program.is_empty() || has_glob(&program) {
                return Err("--run names one program, by its file name".into());
            }
            Request {
                act,
                place: program,
                within: Some(absolute(&folder, cwd, home)?),
                value_from: None,
            }
        }
        Act::Tool => {
            let (server, tool) = place
                .split_once('/')
                .filter(|(server, tool)| !server.is_empty() && !tool.is_empty())
                .ok_or("--tool takes <server>/<tool>")?;
            let from = value_from
                .ok_or("--tool needs the server the value comes from: --value-from <server>")?;
            if [server, tool, from.as_str()]
                .iter()
                .any(|part| has_glob(part))
            {
                return Err("--tool names one server, one tool and one source, no pattern".into());
            }
            Request {
                act,
                place: format!("{server}/{tool}"),
                within: None,
                value_from: Some(from),
            }
        }
    };
    valid_as_kept(&request)?;
    Ok(request)
}

/// A path as an absolute, cleaned path: `~` is `home`, a relative path is
/// taken from `cwd`, `.` and `..` are resolved by their text.
fn absolute(text: &str, cwd: &Path, home: &Path) -> Result<String, String> {
    if has_glob(text) {
        return Err(format!("{text:?} is a pattern: name the folder itself"));
    }
    let path = expand_home(text, home).ok_or_else(|| format!("{text:?}: name a path"))?;
    let path = if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    };
    Ok(clean(&path).to_string_lossy().into_owned())
}

fn expand_home(text: &str, home: &Path) -> Option<PathBuf> {
    if text == "~" {
        return Some(home.to_path_buf());
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return Some(home.join(rest));
    }
    if text.starts_with('~') {
        return None;
    }
    Some(PathBuf::from(text))
}

/// `.` and `..` resolved by the text alone (`/a/b/../c` is `/a/c`; `..` at
/// the root stays at the root).
fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

fn has_glob(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// A host as a rule keeps it: lowercase, `host` or `host:port`. A link is
/// taken down to its host and port.
fn host_place(text: &str) -> Result<String, String> {
    let text = text.trim();
    if has_glob(text) {
        return Err("--to names one host, no pattern: `*` would reach everywhere".into());
    }
    let host = match parse_host(text) {
        Some(host) => host,
        None => return Err(format!("{text:?} is no host")),
    };
    Ok(host.place())
}

/// One host a line reaches, with its port when the line says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub name: String,
    pub port: Option<u16>,
}

impl Host {
    fn place(&self) -> String {
        match self.port {
            Some(port) if self.name.contains(':') => format!("[{}]:{port}", self.name),
            Some(port) => format!("{}:{port}", self.name),
            None => self.name.clone(),
        }
    }
}

/// `host`, `host:port`, `[v6]:port`, `scheme://host[:port]/...`,
/// `user@host`: the host and the port. A scheme with a known port gives it.
fn parse_host(text: &str) -> Option<Host> {
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, text),
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (name, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (name, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => Some(port.parse::<u16>().ok()?),
            None if after.is_empty() => None,
            None => return None,
        };
        (name.to_string(), port)
    } else {
        match authority.split_once(':') {
            Some((name, port)) if !port.is_empty() => (name.to_string(), Some(port.parse().ok()?)),
            Some((name, _)) => (name.to_string(), None),
            None => (authority.to_string(), None),
        }
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if !valid {
        return None;
    }
    let port = port.or(match scheme.as_deref() {
        Some("http") | Some("ws") => Some(80),
        Some("https") | Some("wss") => Some(443),
        Some("ftp") => Some(21),
        Some("ssh") | Some("sftp") => Some(22),
        _ => None,
    });
    Some(Host { name, port })
}

/// How wide a place is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Breadth {
    /// One folder, one host, one program, one tool: a `y` confirms it.
    Narrow,
    /// A place a person names only on purpose (a whole home, a shared
    /// temporary folder): confirmed by typing the place.
    TypeToConfirm,
}

/// Whether a rule may be kept, and how wide it is. `Err` when no
/// confirmation makes it acceptable: the root, everywhere, the system's own
/// folders, a place whose acts are all of impact anyway.
pub fn breadth(request: &Request, home: &Path) -> Result<Breadth, String> {
    valid_as_kept(request)?;
    match request.act {
        Act::Write | Act::Read => Ok(folder_breadth(Path::new(&request.place), home)),
        Act::Run => Ok(folder_breadth(
            Path::new(request.within.as_deref().unwrap_or("/")),
            home,
        )),
        Act::To | Act::Tool => Ok(Breadth::Narrow),
    }
}

/// The checks that hold for a rule however it got to the file.
fn valid_as_kept(request: &Request) -> Result<(), String> {
    match request.act {
        Act::Write | Act::Read => folder_refusal(Path::new(&request.place)),
        Act::Run => {
            if request.place.contains('/') || request.place.is_empty() || has_glob(&request.place) {
                return Err("a --run rule names one program by its file name".into());
            }
            folder_refusal(Path::new(request.within.as_deref().unwrap_or("/")))
        }
        Act::To => {
            let host = parse_host(&request.place)
                .filter(|_| !has_glob(&request.place))
                .ok_or("a --to rule names one host")?;
            if METADATA_HOSTS.contains(&host.name.as_str()) {
                return Err(
                    "the cloud's instance metadata address hands out the machine's credentials; \
                     no rule reaches it"
                        .into(),
                );
            }
            Ok(())
        }
        Act::Tool => {
            let ok = request
                .place
                .split_once('/')
                .is_some_and(|(server, tool)| !server.is_empty() && !tool.is_empty())
                && request.value_from.as_deref().is_some_and(|f| !f.is_empty())
                && !has_glob(&request.place);
            if ok {
                Ok(())
            } else {
                Err("a --tool rule names <server>/<tool> and --value-from <server>".into())
            }
        }
    }
}

fn folder_refusal(folder: &Path) -> Result<(), String> {
    if !folder.is_absolute() || has_glob(&folder.to_string_lossy()) {
        return Err("name one folder by its absolute path".into());
    }
    if folder == Path::new("/") {
        return Err("`/` is the whole machine: name the folder the work is in".into());
    }
    if let Some(why) = impact_place(folder, None) {
        return Err(format!(
            "{} {why}: no rule lets an agent act there",
            folder.display()
        ));
    }
    if SYSTEM_FOLDERS
        .iter()
        .any(|system| folder == Path::new(system))
    {
        return Err(format!(
            "{} is one of the system's own folders: name the folder the work is in",
            folder.display()
        ));
    }
    Ok(())
}

fn folder_breadth(folder: &Path, home: &Path) -> Breadth {
    let shared = SHARED_FOLDERS
        .iter()
        .any(|shared| folder == Path::new(shared));
    let holds_a_home = home.starts_with(folder);
    if shared || holds_a_home {
        Breadth::TypeToConfirm
    } else {
        Breadth::Narrow
    }
}

/// The system's own folders: no rule is kept for one of them whole.
const SYSTEM_FOLDERS: &[&str] = &[
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/lib",
    "/opt",
    "/var",
    "/var/lib",
    "/var/log",
    "/srv",
    "/mnt",
    "/media",
    "/run",
    "/System",
    "/Library",
    "/Applications",
    "/private",
    "/private/var",
    "/nix",
    "/snap",
];

/// Folders everyone writes in: a rule for one whole is confirmed by typing.
const SHARED_FOLDERS: &[&str] = &[
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/private/tmp",
    "/home",
    "/Users",
];

/// The addresses a cloud hands a machine's credentials out from.
const METADATA_HOSTS: &[&str] = &[
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "metadata.google.internal",
    "metadata",
    "100.100.100.200",
];

/// Why a place is a place of impact, or `None`. A path inside one of these
/// keeps its verdict with or without a rule: a secret, what starts at login
/// or boot, privilege, the guard's or an agent's files, the kernel. `home`
/// adds the home's own (`~/.ssh`, `~/.bashrc`, ...); without it the
/// names are matched in any folder.
pub fn impact_place(path: &Path, home: Option<&Path>) -> Option<&'static str> {
    let text = path.to_string_lossy();
    let lower = text.to_ascii_lowercase();
    for (prefix, why) in IMPACT_ROOTS {
        let prefix = Path::new(prefix);
        if path == prefix || path.starts_with(prefix) {
            return Some(why);
        }
    }
    let _ = lower;
    // The guard's programs, wherever a folder of programs keeps them.
    let file = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let in_bin = path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|dir| dir == "bin" || dir == "sbin");
    if in_bin && file.starts_with("innerwarden") {
        return Some("is the guard's own program");
    }
    let names: Vec<String> = path
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    for name in &names {
        if let Some(why) = impact_name(name) {
            return Some(why);
        }
    }
    // Folders that start things, hold an agent's settings or hold keys,
    // wherever they are: below the home, or in a copy of one.
    let _ = home;
    for (at, _) in names.iter().enumerate() {
        for (sub, why) in HOME_IMPACT {
            let fits = names.len() >= at + sub.len()
                && sub
                    .iter()
                    .zip(&names[at..])
                    .all(|(want, have)| want.eq_ignore_ascii_case(have));
            if fits {
                return Some(why);
            }
        }
    }
    None
}

/// Folders of the system that are all impact.
const IMPACT_ROOTS: &[(&str, &str)] = &[
    (
        "/etc",
        "is the system's configuration (privilege, what starts at boot)",
    ),
    ("/boot", "is the kernel's"),
    ("/proc", "is the kernel's"),
    ("/sys", "is the kernel's"),
    ("/dev", "is a device"),
    ("/lib/modules", "is the kernel's"),
    ("/lib/systemd", "starts at boot"),
    ("/usr/lib/systemd", "starts at boot"),
    ("/var/spool/cron", "starts on a schedule"),
    ("/var/lib/innerwarden", "is the guard's own"),
    ("/opt/innerwarden", "is the guard's own"),
    ("/run/innerwarden", "is the guard's own"),
    (
        "/private/etc",
        "is the system's configuration (privilege, what starts at boot)",
    ),
    ("/private/var/root", "is the administrator's home"),
    ("/root", "is the administrator's home"),
    ("/Library/LaunchAgents", "starts at login"),
    ("/Library/LaunchDaemons", "starts at boot"),
    ("/System", "is the system's own"),
];

/// Below the home: what starts at login, holds keys or an agent's settings.
const HOME_IMPACT: &[(&[&str], &str)] = &[
    (&[".ssh"], "holds ssh keys and who may log in"),
    (&[".config", "innerwarden"], "is the guard's own"),
    (&[".local", "state", "innerwarden"], "is the guard's own"),
    (&[".gnupg"], "holds keys"),
    (&[".aws"], "holds cloud credentials"),
    (&[".azure"], "holds cloud credentials"),
    (&[".kube"], "holds cluster credentials"),
    (&[".docker"], "holds registry credentials"),
    (&[".config", "gcloud"], "holds cloud credentials"),
    (&[".config", "gh"], "holds a token"),
    (&[".config", "systemd"], "starts at login"),
    (&[".config", "autostart"], "starts at login"),
    (&[".config", "fish"], "runs at login"),
    (&[".config", "goose"], "is an agent's configuration"),
    (&[".config", "environment.d"], "starts at login"),
    (&[".local", "share", "systemd"], "starts at login"),
    (&["Library", "LaunchAgents"], "starts at login"),
    (&[".claude"], "is an agent's configuration"),
    (&[".codex"], "is an agent's configuration"),
    (&[".cursor"], "is an agent's configuration"),
    (&[".gemini"], "is an agent's configuration"),
    (&[".openclaw"], "is an agent's configuration"),
    (&[".hermes"], "is an agent's configuration"),
    (&[".antigravity"], "is an agent's configuration"),
    (&[".cargo", "bin"], "holds programs every shell runs"),
    (&[".local", "bin"], "holds programs every shell runs"),
];

/// A file or folder name that is impact wherever it is.
fn impact_name(name: &str) -> Option<&'static str> {
    const STARTUP: &[&str] = &[
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        ".zlogout",
        ".kshrc",
        ".cshrc",
        ".tcshrc",
        ".xprofile",
        ".xinitrc",
        ".xsession",
        ".inputrc",
        ".pam_environment",
        "crontab",
        "authorized_keys",
        ".gitconfig",
        ".npmrc",
        ".yarnrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        ".vimrc",
        ".exrc",
        ".mcp.json",
        "agents.md",
        "claude.md",
        "gemini.md",
    ];
    if STARTUP.contains(&name) {
        return Some("starts something, holds a secret or instructs an agent");
    }
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        return Some("holds secrets");
    }
    if name.starts_with("id_")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".kdbx")
        || name.contains("secret")
        || name.contains("credential")
        || name.contains("token")
        || name.contains("password")
    {
        return Some("holds secrets");
    }
    if name.starts_with("sudoers") || name == "shadow" || name == "passwd" {
        return Some("decides privilege");
    }
    if name == ".git" {
        // A repository's hooks and config run code at the next git command.
        return Some("runs code at the next git command");
    }
    None
}

// ---------------------------------------------------------------------------
// What a line does, read whole or not at all
// ---------------------------------------------------------------------------

/// The places one shell line reaches, as its text says them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineFacts {
    /// Every path the line names (an operand, an option's value, a
    /// redirection), absolute and cleaned.
    pub paths: Vec<PathBuf>,
    /// Every host the line names.
    pub hosts: Vec<Host>,
    /// Every program the line runs by a path: its name and its folder.
    pub programs: Vec<(String, PathBuf)>,
}

/// Programs that run another command, code, or a line on another host:
/// a line with one is never read here, so no rule lifts it.
const RUNS_ANOTHER: &[&str] = &[
    "sudo",
    "doas",
    "su",
    "pkexec",
    "runuser",
    "env",
    "xargs",
    "find",
    "fd",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "fish",
    "csh",
    "tcsh",
    "busybox",
    "eval",
    "exec",
    "source",
    ".",
    "command",
    "builtin",
    "nohup",
    "timeout",
    "nice",
    "ionice",
    "stdbuf",
    "taskset",
    "chrt",
    "setsid",
    "flock",
    "systemd-run",
    "script",
    "parallel",
    "watch",
    "time",
    "strace",
    "ltrace",
    "gdb",
    "valgrind",
    "unbuffer",
    "firejail",
    "bwrap",
    "chroot",
    "unshare",
    "nsenter",
    "ip",
    "docker",
    "podman",
    "kubectl",
    "ssh",
    "mosh",
    "git",
    "make",
    "cmake",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "node",
    "python",
    "python2",
    "python3",
    "pip",
    "pip3",
    "uv",
    "uvx",
    "pipx",
    "perl",
    "ruby",
    "php",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "vim",
    "vi",
    "nvim",
    "emacs",
    "less",
    "more",
    "man",
    "tar",
    "zip",
    "unzip",
    "rsync",
    "socat",
    "expect",
    "osascript",
    "open",
    "xdg-open",
    "launchctl",
    "systemctl",
    "crontab",
    "at",
    "batch",
    "tmux",
    "screen",
    "cargo",
    "go",
    "java",
    "dotnet",
    "mvn",
    "gradle",
    "pwsh",
    "powershell",
    "trap",
    "alias",
    "function",
    "declare",
    "typeset",
    "export",
    "set",
    "shopt",
    "read",
    "mapfile",
    "let",
    "test",
    "[",
    "[[",
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "select",
    "coproc",
    "!",
    "pushd",
    "popd",
];

/// Programs whose operands are hosts (and ports), with no scheme to say so.
const HOST_OPERAND_PROGRAMS: &[&str] = &[
    "nc",
    "ncat",
    "netcat",
    "telnet",
    "ping",
    "ping6",
    "dig",
    "nslookup",
    "host",
    "traceroute",
    "mtr",
    "sftp",
    "ftp",
];

/// Read a line whole, or `None`: a character the shell would still change
/// (`$`, a backtick, `\`, a parenthesis or brace, a heredoc, a line
/// break), an assignment before a program, a `~user`, or a program that
/// runs another one. Paths are taken from `cwd`, `~` is `home`.
pub fn line_facts(line: &str, cwd: &Path, home: &Path) -> Option<LineFacts> {
    let commands = simple_commands(line)?;
    let mut facts = LineFacts::default();
    let mut cwd = cwd.to_path_buf();
    for command in commands {
        let SimpleCommand {
            words,
            targets,
            before,
            after,
        } = command;
        let program = words.first()?;
        if program.contains('=') || program.is_empty() {
            return None;
        }
        // `cd <folder> && ...`: what follows runs there. Read only in that
        // form: after `;` or `||` the next command runs where it was when
        // the `cd` fails, and in a pipeline or in the background it changes
        // nothing after it.
        if program == "cd" {
            let [_, folder] = words.as_slice() else {
                return None;
            };
            let starts = matches!(before.as_str(), "" | "&&");
            let goes_on = matches!(after.as_str(), "" | "&&");
            if !starts || !goes_on || folder == "-" || !targets.is_empty() {
                return None;
            }
            cwd = path_of(folder, &cwd, home)?;
            // Working in a place of impact is reaching it.
            if impact_place(&cwd, Some(home)).is_some() {
                facts.paths.push(cwd.clone());
            }
            continue;
        }
        let cwd = cwd.as_path();
        let base = program.rsplit('/').next().unwrap_or(program);
        if RUNS_ANOTHER.contains(&base) {
            return None;
        }
        if program.contains('/') {
            let path = path_of(program, cwd, home)?;
            let folder = path.parent().map(Path::to_path_buf).unwrap_or_default();
            facts.programs.push((base.to_string(), folder));
            facts.paths.push(path);
        }
        let names_hosts = HOST_OPERAND_PROGRAMS.contains(&base);
        let mut host_here: Option<usize> = None;
        for word in &words[1..] {
            let value = match word.split_once('=') {
                Some((name, value)) if name.starts_with('-') => value,
                // `-o/x`, `-d@file`: a value glued to a short option is
                // not read here, so the line is not either.
                _ if word.starts_with('-') && word.contains(['/', '~', '@', ':']) => return None,
                _ if word.starts_with('-') => continue,
                _ => word.as_str(),
            };
            // `nc host 4444`: the port after the host.
            if names_hosts && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                if let Some(at) = host_here.take() {
                    if facts.hosts[at].port.is_none() {
                        facts.hosts[at].port = value.parse().ok();
                        continue;
                    }
                }
            }
            if let Some(host) = host_in(value, names_hosts) {
                facts.hosts.push(host);
                host_here = Some(facts.hosts.len() - 1);
                // `user@host:path` names a path on the host: not here.
                continue;
            }
            let value = value.strip_prefix('@').unwrap_or(value);
            if value.is_empty() || is_count_or_mode(value) || is_null_device(value) {
                continue;
            }
            facts.paths.push(path_of(value, cwd, home)?);
        }
        for target in targets {
            if is_null_device(&target) {
                continue;
            }
            facts.paths.push(path_of(&target, cwd, home)?);
        }
    }
    Some(facts)
}

/// A host a word names: a link, `user@host[:...]`, an address, or an
/// operand of a program whose operands are hosts.
fn host_in(word: &str, operands_are_hosts: bool) -> Option<Host> {
    if word.contains("://") {
        return parse_host(word);
    }
    let head = word.split(['/', ':']).next().unwrap_or("");
    if head.contains('@') {
        // `user@host:path` (scp, rsync), `user@host`.
        let host = head.rsplit_once('@').map_or(head, |(_, host)| host);
        let port = word
            .strip_prefix(head)
            .and_then(|rest| rest.strip_prefix(':'))
            .and_then(|rest| rest.parse::<u16>().ok());
        return parse_host(host).map(|found| Host {
            port: port.or(found.port),
            ..found
        });
    }
    if is_ipv4(head) {
        return parse_host(word);
    }
    if operands_are_hosts && !word.contains('/') && !word.bytes().all(|b| b.is_ascii_digit()) {
        return parse_host(word);
    }
    None
}

/// A word that is a number or a file mode (`0`, `644`, `u+x`, `go-w`):
/// an option's value, never a file the line means.
fn is_count_or_mode(word: &str) -> bool {
    if word.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let who_end = word
        .find(|c: char| !matches!(c, 'u' | 'g' | 'o' | 'a'))
        .unwrap_or(word.len());
    let rest = &word[who_end..];
    rest.len() >= 2
        && matches!(rest.as_bytes()[0], b'+' | b'-' | b'=')
        && rest[1..]
            .chars()
            .all(|c| matches!(c, 'r' | 'w' | 'x' | 'X' | 's' | 't'))
}

fn is_null_device(word: &str) -> bool {
    matches!(
        word,
        "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/zero"
    )
}

fn is_ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A word as an absolute, cleaned path. `None` for a `~user`, or a pattern
/// part that could reach `..` (one that starts with `.`).
fn path_of(word: &str, cwd: &Path, home: &Path) -> Option<PathBuf> {
    let path = expand_home(word, home)?;
    for part in path.components() {
        if let Component::Normal(name) = part {
            let name = name.to_string_lossy();
            if name.starts_with('.') && has_glob(&name) {
                return None;
            }
        }
    }
    let path = if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    };
    Some(clean(&path))
}

struct SimpleCommand {
    words: Vec<String>,
    /// The files its redirections name.
    targets: Vec<String>,
    /// The operator before it and after it (`;`, `&&`, `|`, ...), empty at
    /// either end of the line.
    before: String,
    after: String,
}

/// The simple commands of a line, split on `;`, `&`, `&&`, `|`, `||`,
/// with the files their redirections name. `None` for anything the shell
/// would still change, or a heredoc.
fn simple_commands(line: &str) -> Option<Vec<SimpleCommand>> {
    if line.chars().any(|c| {
        matches!(
            c,
            '$' | '`' | '\\' | '(' | ')' | '{' | '}' | '\n' | '\r' | '\0'
        )
    }) {
        return None;
    }
    let chars: Vec<char> = line.chars().collect();
    let mut commands = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut redirect_next = false;
    let mut before = String::new();
    let mut at = 0;
    let flush = |word: &mut String,
                 in_word: &mut bool,
                 words: &mut Vec<String>,
                 targets: &mut Vec<String>,
                 redirect_next: &mut bool|
     -> Option<()> {
        if !*in_word {
            return Some(());
        }
        let text = std::mem::take(word);
        *in_word = false;
        if *redirect_next {
            *redirect_next = false;
            // `>&2`, `2>&1`, `>&-`: a descriptor, not a file.
            if !(text.starts_with('&') && text[1..].chars().all(|c| c.is_ascii_digit() || c == '-'))
            {
                targets.push(text.trim_start_matches('&').to_string());
            }
        } else {
            words.push(text);
        }
        Some(())
    };
    while at < chars.len() {
        let c = chars[at];
        match c {
            '\'' | '"' => {
                let close = chars[at + 1..].iter().position(|&q| q == c)? + at + 1;
                word.extend(&chars[at + 1..close]);
                in_word = true;
                at = close + 1;
                continue;
            }
            ' ' | '\t' => {
                flush(
                    &mut word,
                    &mut in_word,
                    &mut words,
                    &mut targets,
                    &mut redirect_next,
                )?;
            }
            ';' | '&' | '|' => {
                // `&>` / `&>>` redirect both streams to a file.
                if c == '&' && chars.get(at + 1) == Some(&'>') && !in_word {
                    flush(
                        &mut word,
                        &mut in_word,
                        &mut words,
                        &mut targets,
                        &mut redirect_next,
                    )?;
                    if redirect_next {
                        return None;
                    }
                    at += 2;
                    if chars.get(at) == Some(&'>') {
                        at += 1;
                    }
                    redirect_next = true;
                    continue;
                }
                // `>&2` is read in the redirection word.
                if c == '&' && redirect_next && !in_word {
                    word.push('&');
                    in_word = true;
                    at += 1;
                    continue;
                }
                flush(
                    &mut word,
                    &mut in_word,
                    &mut words,
                    &mut targets,
                    &mut redirect_next,
                )?;
                if redirect_next {
                    return None;
                }
                let mut operator = c.to_string();
                while chars
                    .get(at + 1)
                    .is_some_and(|n| matches!(n, ';' | '&' | '|'))
                {
                    at += 1;
                    operator.push(chars[at]);
                }
                if !words.is_empty() || !targets.is_empty() {
                    commands.push(SimpleCommand {
                        words: std::mem::take(&mut words),
                        targets: std::mem::take(&mut targets),
                        before: std::mem::take(&mut before),
                        after: operator.clone(),
                    });
                }
                before = operator;
            }
            '>' | '<' => {
                // A heredoc, a here-string or a process substitution.
                if c == '<' && chars.get(at + 1) == Some(&'<') {
                    return None;
                }
                // `2>`: the descriptor is no word.
                if in_word && word.chars().all(|d| d.is_ascii_digit()) {
                    word.clear();
                    in_word = false;
                }
                flush(
                    &mut word,
                    &mut in_word,
                    &mut words,
                    &mut targets,
                    &mut redirect_next,
                )?;
                if redirect_next {
                    return None;
                }
                while chars.get(at + 1).is_some_and(|n| matches!(n, '>' | '|')) {
                    at += 1;
                }
                if c == '<' && chars.get(at + 1) == Some(&'>') {
                    at += 1;
                }
                redirect_next = true;
            }
            '#' if !in_word => break,
            _ => {
                word.push(c);
                in_word = true;
            }
        }
        at += 1;
    }
    flush(
        &mut word,
        &mut in_word,
        &mut words,
        &mut targets,
        &mut redirect_next,
    )?;
    if redirect_next {
        return None;
    }
    if !words.is_empty() || !targets.is_empty() {
        commands.push(SimpleCommand {
            words,
            targets,
            before,
            after: String::new(),
        });
    }
    if commands.iter().any(|command| command.words.is_empty()) {
        return None;
    }
    Some(commands)
}

// ---------------------------------------------------------------------------
// Which reasons an act lifts, and the lift itself
// ---------------------------------------------------------------------------

/// The act a charged reason of the guard is about, or `None` when no rule
/// lifts it.
pub fn act_of(signal: &str, detail: &str) -> Option<Act> {
    match signal {
        "bare_ip_fetch" | "internal_network_target" | "tls_verification_disabled" => Some(Act::To),
        "insecure_permissions" => Some(Act::Write),
        "dangerous_command" => {
            let what = detail.strip_prefix("dangerous command: ").unwrap_or(detail);
            match what {
                "shred (unrecoverable delete)"
                | "truncate to zero"
                | "cp /dev/null (file overwrite)"
                | "install from /dev/null (file overwrite)"
                | "world-writable" => Some(Act::Write),
                "curl POST file" => Some(Act::To),
                _ => None,
            }
        }
        _ => None,
    }
}

/// What a refusal of one line is made of, as a rule reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Liftable {
    /// The acts its charged reasons are about, but for a shared folder.
    pub acts: Vec<Act>,
    /// The line as [`line_facts`] reads it, when it reads whole.
    pub facts: Option<LineFacts>,
    /// Every shared folder's path the line names (`/tmp/...`), when the
    /// guard charged it for naming one.
    pub shared: Vec<PathBuf>,
}

/// The folders every account writes in: a line that names one is charged
/// for it (`tmp_execution`).
const SHARED_ROOTS: &[&str] = &["/tmp", "/private/tmp", "/var/tmp", "/dev/shm"];

/// Every path in a shared folder the text of a line names, anywhere in it
/// (an operand, a value, a heredoc's body), cleaned. `None` when one
/// could reach out of its shared folder (`/tmp/../etc`, a pattern that may
/// match `..`).
fn shared_mentions(line: &str, home: &Path) -> Option<Vec<PathBuf>> {
    let mut found = Vec::new();
    for token in path_tokens(line) {
        let Some(path) = expand_home(&token, home) else {
            continue;
        };
        let raw_shared = SHARED_ROOTS
            .iter()
            .any(|root| path.starts_with(root) && path.is_absolute());
        if !raw_shared {
            continue;
        }
        for part in path.components() {
            if let Component::Normal(name) = part {
                let name = name.to_string_lossy();
                if name.starts_with('.') && has_glob(&name) {
                    return None;
                }
            }
        }
        let cleaned = clean(&path);
        if !SHARED_ROOTS.iter().any(|root| cleaned.starts_with(root)) {
            return None;
        }
        found.push(cleaned);
    }
    Some(found)
}

/// Every word of a text that names a file or folder by part of a path
/// (`$HOME/.ssh/id`, `"/.bashrc"`, `.env`): what is held to the names of
/// impact wherever the path starts.
fn named_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"'
                    | '`'
                    | ';'
                    | '&'
                    | '|'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '='
                    | ','
                    | '['
                    | ']'
                    | '$'
                    | '\\'
                    | '+'
            )
    })
    .filter(|token| (token.contains('/') || token.starts_with('.')) && !is_null_device(token))
}

/// The words of a text that may be paths: split on what a shell or a
/// language puts between them (spaces, quotes, operators, `=`, `:`, `,`).
fn path_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"'
                    | '`'
                    | ';'
                    | '&'
                    | '|'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '='
                    | ':'
                    | ','
                    | '['
                    | ']'
                    | '$'
                    | '\\'
            )
    })
    .filter(|token| token.starts_with('/') || token.starts_with("~/") || *token == "~")
    .map(str::to_string)
    .collect()
}

/// Why a verdict cannot be lifted by any rule, or what it is made of.
pub fn liftable(
    line: &str,
    verdict: &Value,
    cwd: &Path,
    home: &Path,
) -> Result<Liftable, &'static str> {
    let recommendation = verdict.get("recommendation").and_then(Value::as_str);
    if !matches!(recommendation, Some("deny") | Some("review")) {
        return Err("nothing to lift");
    }
    if verdict
        .get("decided_by")
        .and_then(Value::as_str)
        .is_some_and(|by| by != "rules")
    {
        return Err("decided by another layer");
    }
    if verdict
        .get("atr_matches")
        .and_then(Value::as_array)
        .is_some_and(|matches| !matches.is_empty())
    {
        return Err("a rule of the ATR corpus matched");
    }
    let mut acts = Vec::new();
    let mut names_shared = false;
    for signal in verdict
        .get("signals")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let charged = signal
            .get("score")
            .and_then(Value::as_u64)
            .is_none_or(|score| score > 0);
        if !charged {
            continue;
        }
        let name = signal.get("signal").and_then(Value::as_str).unwrap_or("");
        let detail = signal.get("detail").and_then(Value::as_str).unwrap_or("");
        if name == SHARED_FOLDER_SIGNAL {
            names_shared = true;
            continue;
        }
        let act = act_of(name, detail).ok_or("a reason no rule lifts")?;
        if !acts.contains(&act) {
            acts.push(act);
        }
    }
    if acts.is_empty() && !names_shared {
        return Err("no reason a rule lifts");
    }
    // Every path the text names, read or not: none may be a place of impact,
    // nor any address that hands out credentials.
    if path_tokens(line)
        .iter()
        .filter(|token| !is_null_device(token))
        .any(|token| {
            expand_home(token, home)
                .is_some_and(|path| impact_place(&clean(&path), Some(home)).is_some())
        })
        || named_tokens(line).any(|token| impact_place(Path::new(token), None).is_some())
    {
        return Err("the line names a place of impact");
    }
    if METADATA_HOSTS
        .iter()
        .any(|host| host.contains('.') && line.to_ascii_lowercase().contains(host))
    {
        return Err("the line names a credential address");
    }
    let facts = line_facts(line, cwd, home);
    if let Some(facts) = &facts {
        if facts
            .paths
            .iter()
            .any(|path| impact_place(path, Some(home)).is_some())
        {
            return Err("the line reaches a place of impact");
        }
        if facts
            .hosts
            .iter()
            .any(|host| METADATA_HOSTS.contains(&host.name.as_str()))
        {
            return Err("the line reaches a credential address");
        }
    }
    // An act is read from the line whole. A shared folder named is read from
    // the text, on a review only: the default posture already lets a review
    // run once the person is asked, and every place named is checked above.
    if !acts.is_empty() && facts.is_none() {
        return Err("the line does not read whole");
    }
    let shared = if names_shared {
        let shared = shared_mentions(line, home).ok_or("a shared folder's path leaves it")?;
        if shared.is_empty() {
            return Err("the shared folder is not named in the line");
        }
        if facts.is_none()
            && verdict.get("recommendation").and_then(Value::as_str) != Some("review")
        {
            return Err("the line does not read whole");
        }
        shared
    } else {
        Vec::new()
    };
    Ok(Liftable {
        acts,
        facts,
        shared,
    })
}

/// The reason the guard charges a line for naming a shared folder.
const SHARED_FOLDER_SIGNAL: &str = "tmp_execution";

/// Whether every shared folder's path a line names is inside a rule: a
/// folder the person lets an agent change, or the folder of a program the
/// person lets it run there. A program the line runs from a shared folder
/// must have its own `--run` rule.
fn shared_covered(liftable: &Liftable, rules: &[&PlaceRule]) -> bool {
    let shared = |path: &Path| SHARED_ROOTS.iter().any(|root| path.starts_with(root));
    if let Some(facts) = &liftable.facts {
        let run_there: Vec<(String, PathBuf)> = facts
            .programs
            .iter()
            .filter(|(_, folder)| shared(folder))
            .cloned()
            .collect();
        let only_these = LineFacts {
            programs: run_there,
            ..LineFacts::default()
        };
        if !only_these.programs.is_empty() && !covered(Act::Run, &only_these, rules) {
            return false;
        }
    }
    liftable.shared.iter().all(|path| {
        rules.iter().any(|rule| match rule.act {
            Act::Write => path.starts_with(&rule.place),
            // A `--run` rule covers its folder only on a line that runs its
            // program from there.
            Act::Run => liftable.facts.as_ref().is_some_and(|facts| {
                rule.within.as_deref().is_some_and(|within| {
                    path.starts_with(within)
                        && facts
                            .programs
                            .iter()
                            .any(|(name, folder)| name == &rule.place && folder.starts_with(within))
                })
            }),
            _ => false,
        })
    })
}

/// Whether every place `facts` reaches for `act` is inside one of `rules`.
fn covered(act: Act, facts: &LineFacts, rules: &[&PlaceRule]) -> bool {
    match act {
        Act::To => {
            !facts.hosts.is_empty()
                && facts.hosts.iter().all(|host| {
                    rules.iter().any(|rule| {
                        rule.act == Act::To
                            && parse_host(&rule.place).is_some_and(|allowed| {
                                allowed.name == host.name
                                    && (allowed.port.is_none() || allowed.port == host.port)
                            })
                    })
                })
        }
        Act::Write | Act::Read => {
            !facts.paths.is_empty()
                && facts.paths.iter().all(|path| {
                    rules.iter().any(|rule| {
                        // A folder one may change is one one may read.
                        (rule.act == act || (act == Act::Read && rule.act == Act::Write))
                            && path.starts_with(&rule.place)
                    })
                })
        }
        Act::Run => {
            !facts.programs.is_empty()
                && facts.programs.iter().all(|(name, folder)| {
                    rules.iter().any(|rule| {
                        rule.act == Act::Run
                            && &rule.place == name
                            && rule
                                .within
                                .as_deref()
                                .is_some_and(|within| folder.starts_with(within))
                    })
                })
        }
        Act::Tool => false,
    }
}

/// The verdict with `rules` applied: `Some` with the rules that lifted it
/// when every act of the refusal is covered, else `None`.
pub fn lift<'a>(
    line: &str,
    verdict: &Value,
    cwd: &Path,
    home: &Path,
    rules: &'a [PlaceRule],
) -> Option<(Value, Vec<&'a PlaceRule>)> {
    if rules.is_empty() {
        return None;
    }
    let found = liftable(line, verdict, cwd, home).ok()?;
    let all: Vec<&PlaceRule> = rules.iter().collect();
    let empty = LineFacts::default();
    let facts = found.facts.as_ref().unwrap_or(&empty);
    let acts_covered =
        |rules: &[&PlaceRule]| found.acts.iter().all(|act| covered(*act, facts, rules));
    if !acts_covered(&all) || (!found.shared.is_empty() && !shared_covered(&found, &all)) {
        return None;
    }
    // The rules that cover something of this line, for the record.
    let used: Vec<&PlaceRule> = all
        .iter()
        .copied()
        .filter(|rule| {
            found.acts.iter().any(|act| covered(*act, facts, &[rule]))
                || found.shared.iter().any(|path| {
                    path.starts_with(&rule.place)
                        || rule.within.as_deref().is_some_and(|w| path.starts_with(w))
                })
        })
        .collect();
    let mut out = verdict.clone();
    let obj = out.as_object_mut()?;
    let ids: Vec<String> = used
        .iter()
        .map(|rule| format!("{} ({} {})", rule.id, rule.act.flag(), rule.place))
        .collect();
    let base = verdict
        .get("explanation")
        .and_then(Value::as_str)
        .unwrap_or("");
    obj.insert("recommendation".into(), "allow".into());
    obj.insert("decided_by".into(), "user".into());
    obj.insert(
        "explanation".into(),
        format!("{base} [allowed by the person's rule {}]", ids.join(", "))
            .trim()
            .into(),
    );
    obj.insert(
        "person_rules".into(),
        used.iter()
            .map(|rule| rule.id.clone())
            .collect::<Vec<_>>()
            .into(),
    );
    Some((out, used))
}

/// The one line a person runs to let this refusal through, or `None` when
/// no rule may lift it. Only the act and place of THIS refusal: one host,
/// the folder the changed files are in, one program in its folder.
pub fn suggestion(line: &str, verdict: &Value, cwd: &Path, home: &Path) -> Option<String> {
    let found = liftable(line, verdict, cwd, home).ok()?;
    let request = match (found.acts.as_slice(), found.facts.as_ref()) {
        ([], _) => shared_request(&found)?,
        ([act], Some(facts)) if found.shared.is_empty() => act_request(*act, facts)?,
        _ => return None,
    };
    // Only a place a `y` confirms is offered: a wider one is the person's
    // to type on purpose.
    if breadth(&request, home).ok()? != Breadth::Narrow {
        return None;
    }
    let rule = PlaceRule {
        id: String::new(),
        act: request.act,
        place: request.place,
        within: request.within,
        value_from: request.value_from,
        added: String::new(),
        confirmed_by: String::new(),
    };
    Some(rule.command_line())
}

/// The rule for a line refused only for naming a shared folder: the one
/// program it runs from there with `--run`, else the folder its paths there
/// are in with `--write`.
fn shared_request(found: &Liftable) -> Option<Request> {
    if let Some(facts) = &found.facts {
        let there: Vec<&(String, PathBuf)> = facts
            .programs
            .iter()
            .filter(|(_, folder)| SHARED_ROOTS.iter().any(|root| folder.starts_with(root)))
            .collect();
        if let [(name, folder)] = there.as_slice() {
            if found.shared.iter().all(|path| path.starts_with(folder)) {
                return Some(Request {
                    act: Act::Run,
                    place: name.clone(),
                    within: Some(folder.to_string_lossy().into_owned()),
                    value_from: None,
                });
            }
        }
        if !there.is_empty() {
            return None;
        }
    }
    let folders: Vec<PathBuf> = found
        .shared
        .iter()
        .map(|path| path.parent().map(Path::to_path_buf).unwrap_or_default())
        .collect();
    let common = common_folder(&folders)?;
    Some(Request {
        act: Act::Write,
        place: common.to_string_lossy().into_owned(),
        within: None,
        value_from: None,
    })
}

fn act_request(act: Act, facts: &LineFacts) -> Option<Request> {
    Some(match act {
        Act::To => {
            let mut hosts: Vec<String> = facts.hosts.iter().map(Host::place).collect();
            hosts.sort();
            hosts.dedup();
            let [host] = hosts.as_slice() else {
                return None;
            };
            Request {
                act: Act::To,
                place: host.clone(),
                within: None,
                value_from: None,
            }
        }
        Act::Write | Act::Read => {
            let folders: Vec<PathBuf> = facts
                .paths
                .iter()
                .map(|path| path.parent().map(Path::to_path_buf).unwrap_or_default())
                .collect();
            let common = common_folder(&folders)?;
            Request {
                act,
                place: common.to_string_lossy().into_owned(),
                within: None,
                value_from: None,
            }
        }
        Act::Run => {
            let [(name, folder)] = facts.programs.as_slice() else {
                return None;
            };
            Request {
                act: Act::Run,
                place: name.clone(),
                within: Some(folder.to_string_lossy().into_owned()),
                value_from: None,
            }
        }
        Act::Tool => return None,
    })
}

fn common_folder(folders: &[PathBuf]) -> Option<PathBuf> {
    let mut common = folders.first()?.clone();
    for folder in &folders[1..] {
        while !folder.starts_with(&common) {
            if !common.pop() {
                return None;
            }
        }
    }
    Some(common)
}

/// What the person is told before they confirm a rule: what it lets
/// through, and what it never does.
pub fn confirmation_text(request: &Request) -> String {
    let what = match request.act {
        Act::Write => format!(
            "Lets an AI agent change files inside {} where the guard refused only that \
             (shred, empty, overwrite with nothing, open up a file's mode), on a line it reads whole.",
            request.place
        ),
        Act::Read => format!(
            "Lets an AI agent read files inside {} where the guard refused only that, on a line \
             it reads whole.",
            request.place
        ),
        Act::To => format!(
            "Lets an AI agent reach {} where the guard refused only that (an address, an internal \
             host, a check of its certificate turned off, a file posted to it), on a line it \
             reads whole.",
            request.place
        ),
        Act::Run => format!(
            "Lets an AI agent run the program {} kept in {} where the guard refused only that, \
             on a line it reads whole.",
            request.place,
            request.within.as_deref().unwrap_or("?")
        ),
        Act::Tool => {
            let (server, tool) = request.place.split_once('/').unwrap_or((&request.place, ""));
            format!(
                "Lets a value that came from {}'s results go to the tool {tool} of {server}, \
                 where the guard refused only that.",
                request.value_from.as_deref().unwrap_or(server)
            )
        }
    };
    format!(
        "{what}\nIt never lets through, even there: reading or sending a secret, writing what \
         starts at login or boot (shell startup files, systemd, cron, autostart, ssh), privilege, \
         changes to InnerWarden or the kernel, mass removal, code fetched and run. Those keep \
         their verdict."
    )
}

/// A word a shell reads as itself.
pub fn quoted(word: &str) -> String {
    let plain = !word.is_empty()
        && word.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '/' | '.' | '-' | '_' | ':' | '@' | '+' | ',' | '%' | '[' | ']'
                )
        });
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

// ---------------------------------------------------------------------------
// A tool call the MCP proxy refused
// ---------------------------------------------------------------------------

/// One finding of a refused tool call, as a rule reads it.
pub struct McpFinding<'a> {
    pub rule: &'a str,
    pub block: bool,
}

/// Whether a refused tool call is refused for one reason only: a value
/// one of the server's results said, sent back to `tool` (`AG-TAINT`).
pub fn refused_for_provenance_only(findings: &[McpFinding<'_>]) -> bool {
    let blocking: Vec<&McpFinding<'_>> = findings.iter().filter(|f| f.block).collect();
    !blocking.is_empty() && blocking.iter().all(|f| f.rule == "AG-TAINT")
}

/// The rule that lets a value of `server` go to `server`'s `tool`, if one.
pub fn tool_rule<'a>(server: &str, tool: &str, rules: &'a [PlaceRule]) -> Option<&'a PlaceRule> {
    let place = format!("{server}/{tool}");
    rules.iter().find(|rule| {
        rule.act == Act::Tool && rule.place == place && rule.value_from.as_deref() == Some(server)
    })
}

/// The line that lets a value of `server` go to `server`'s `tool`.
pub fn tool_suggestion(server: &str, tool: &str) -> Option<String> {
    let request = Request {
        act: Act::Tool,
        place: format!("{server}/{tool}"),
        within: None,
        value_from: Some(server.to_string()),
    };
    valid_as_kept(&request).ok()?;
    if has_glob(server) || has_glob(tool) || server.contains('/') || tool.contains('/') {
        return None;
    }
    Some(
        PlaceRule {
            id: String::new(),
            act: request.act,
            place: request.place,
            within: None,
            value_from: request.value_from,
            added: String::new(),
            confirmed_by: String::new(),
        }
        .command_line(),
    )
}

#[cfg(test)]
#[path = "suppress_place_tests.rs"]
mod tests;
