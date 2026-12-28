//! What an agent may run of InnerWarden Pro's own tools, `innerwarden-ctl`
//! and `innerwarden-config-sign`: what is written down here, and nothing
//! else.
//!
//! The guard named the commands that lower a protection, and each reading of
//! that list found one it did not have: a rule turned off, the responder's
//! mode, the second factor, an address unblocked. So the list is of what
//! runs. A command that is not on it, a new one included, is the person's
//! and is refused, and so is an option of a read that is not written beside
//! it. The Pro keeps the same rule inside a guarded agent's scope; this one
//! answers before the command starts, whatever the account.
//!
//! Beside the reads stand the set-up lines the documentation has an agent
//! run on a host that is being put together ([`SET_UP`]). Each raises a
//! protection or shows one, with only the options that keep it so.
//!
//! What asks for the help of any command runs: it prints and does nothing.

use super::words_after::is_help;
use crate::shell_words::{Mark, Word};

/// What a command takes beside its options.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    Nothing,
    /// One word: an address, a path.
    One,
    /// A program and its words, which are not read here.
    Rest,
}
use Takes::{Nothing, One, Rest};

/// A command an agent may run.
struct Allowed {
    path: &'static str,
    /// Its options, apart by spaces; one that takes a value ends in `=`.
    options: &'static str,
    takes: Takes,
    /// The option without which it is the person's; empty when none.
    only_with: &'static str,
}

const fn a(path: &'static str, options: &'static str, takes: Takes) -> Allowed {
    with(path, "", options, takes)
}

const fn with(
    path: &'static str,
    only_with: &'static str,
    options: &'static str,
    takes: Takes,
) -> Allowed {
    Allowed {
        path,
        options,
        takes,
        only_with,
    }
}

/// The options every command here may carry: say what it would do, and
/// print it for a program to read.
const EVERY_COMMAND: &str = "--dry-run --json";

/// The reads of `innerwarden-ctl`, and the agent's own MCP proxy and server.
#[rustfmt::skip]
const CTL_READS: &[Allowed] = &[
    a("action", "", Nothing),
    a("agent kernel", "--technical --json", Nothing),
    a("agent kernel status", "", Nothing),
    a("agent list", "", Nothing),
    a("agent mandate", "--days= --json", One),
    a("agent mcp-serve", "--label=", Nothing),
    a("agent proxy", "--mode= --label= --error-response", Rest),
    a("agent scan", "", Nothing),
    a("agent status", "", Nothing),
    a("agent-user status", "", Nothing),
    a("allowlist list", "", Nothing),
    a("audit anchor", "--json", Nothing),
    a("audit verify", "--file= --anchor= --json --pubkey= --pubkey-mldsa87= --require-hybrid", Nothing),
    a("case", "", Nothing),
    a("case list", "--days= --detector= --waiting --json", Nothing),
    a("completions", "", One),
    a("config mesh status", "", Nothing),
    a("config validate", "--path=", Nothing),
    a("config-signing status", "--anchor=", Nothing),
    a("dashboard", "", Nothing),
    a("dashboard status", "", Nothing),
    a("dashboard tunnel", "", Nothing),
    a("decisions", "--days= --action=", Nothing),
    a("doctor", "--probe-geoip", Nothing),
    a("entity", "--days=", One),
    a("exec-gate notice", "", Nothing),
    a("exec-gate status", "", Nothing),
    a("export", "--from= --to= --format=", One),
    a("gdpr export", "--entity=", Nothing),
    a("get", "", Nothing),
    a("get decisions", "--days= --action=", Nothing),
    a("get entity", "--days=", One),
    a("get events", "--limit= --kind= --json", Nothing),
    a("get incidents", "--days= --severity= --live", Nothing),
    a("get metrics", "", Nothing),
    a("get posture", "", Nothing),
    a("get report", "--date=", Nothing),
    a("get responses", "--history --since-days= --ip=", Nothing),
    a("get sensors", "", Nothing),
    a("get status", "--modules-dir= --days=", One),
    a("guardian-judge status", "", Nothing),
    a("harden", "--verbose", Nothing),
    a("incidents", "--days= --severity= --live", Nothing),
    a("list", "", Nothing),
    a("mesh status", "", Nothing),
    a("metrics", "", Nothing),
    a("module list", "--modules-dir=", Nothing),
    a("module search", "", One),
    a("module status", "--modules-dir=", One),
    a("module validate", "--strict", One),
    a("navigator", "", Nothing),
    a("report", "--date=", Nothing),
    a("rule list", "--type= -t=", Nothing),
    a("rule validate", "", One),
    a("scan", "--modules-dir=", One),
    a("seam events", "--lines= --file=", Nothing),
    a("sensor-status", "", Nothing),
    a("status", "--modules-dir= --days=", One),
    a("stream", "--type= --interval=", Nothing),
    a("suppress list", "", Nothing),
    a("system", "", Nothing),
    a("system chain-break list", "--json", Nothing),
    a("system circuit-status", "--json", Nothing),
    a("system doctor", "--probe-geoip", Nothing),
    a("system export", "--from= --to= --format=", One),
    a("system gdpr export", "--entity=", Nothing),
    a("system harden", "--verbose", Nothing),
    a("system hypervisor", "--json", Nothing),
    a("system kg-shadow-report", "--days= --json", Nothing),
    a("system navigator", "", Nothing),
    a("system scan", "--modules-dir=", Nothing),
    a("system smm", "--json --drift", Nothing),
    a("tail", "--type= --interval=", Nothing),
    a("trust", "", Nothing),
    a("trust list", "", Nothing),
    a("trust suppressions", "", Nothing),
    a("welcome", "", Nothing),
];

/// The set-up lines of `innerwarden-ctl` the documentation has an agent run.
/// Not here, and the person's: `setup`, `arm` itself, `exec-gate enforce`,
/// the responder, the alert channels, and any option that accepts, skips a
/// signature check or answers for the person.
#[rustfmt::skip]
const CTL_SET_UP: &[Allowed] = &[
    with("arm", "--check", "--check", Nothing),
    with("exec-gate arm", "--observe", "--pid= --observe", Nothing),
    a("exec-gate rehearse", "--pid= --window=", Nothing),
    a("agent connect", "--name= --label= --unit= --no-wait", One),
    a("dashboard login", "--password-file=", Nothing),
    // The guard's hook put in, never `--remove`, `--monitor` or a server of
    // the line's own (`--url`).
    a("agent install-hook", "--agent= --keep-mode --block-review", Nothing),
    a("install-warden", "", Nothing),
    a("system calibrate", "", Nothing),
    a("upgrade", "--check --from= --repair-host --version=", Nothing),
    with("uninstall", "--dry-run", "--purge --yes", Nothing),
    a("verify", "", Nothing),
];

/// The reads of `innerwarden-config-sign`, and the pre-start of the agent's
/// own unit (`scope-agent --self`).
#[rustfmt::skip]
const SIGN_READS: &[Allowed] = &[
    a("audit verify", "--anchor= --pubkey= --pubkey-mldsa87= --require-hybrid", Nothing),
    a("capabilities", "", Nothing),
    a("connect-guard status", "", Nothing),
    a("dns-guard rehearse", "--events= --window= --platform-names=", Nothing),
    a("dns-guard status", "--denylist= --events= --extra-deny=", Nothing),
    a("exec-gate canary-status", "", Nothing),
    a("exec-gate list", "--file= --pending", Nothing),
    a("exec-gate rehearse", "--file= --window=", Nothing),
    a("exec-gate status", "--file=", Nothing),
    a("license status", "--license= --json", Nothing),
    a("license verify", "--license=", Nothing),
    a("machine-id", "", Nothing),
    a("secret-guard list", "--file=", Nothing),
    a("secret-guard rehearse", "--window= --file=", Nothing),
    a("secret-guard status", "--file=", Nothing),
    a("signal-guard status", "", Nothing),
    a("system-guard rehearse", "--window=", Nothing),
    a("system-guard status", "", Nothing),
    a("userns-guard rehearse", "--window=", Nothing),
    a("userns-guard status", "", Nothing),
    a("verify", "--pubkey= --anchor= --config=", Nothing),
    a("workspace-guard status", "", Nothing),
];

/// The set-up lines of `innerwarden-config-sign` the documentation has an
/// agent run. A `rehearse` here is without its `--accept`.
#[rustfmt::skip]
const SIGN_SET_UP: &[Allowed] = &[
    a("connect-guard rehearse", "--window=", Nothing),
    a("workspace-guard rehearse", "--window=", Nothing),
    a("signal-guard rehearse", "--window=", Nothing),
    a("dns-guard scope-agent", "--pid= --apply", Nothing),
    // A scope only grows; `--clear` is the person's.
    a("exec-gate scope-agent", "--self --pid= --apply", Nothing),
    a("secret-guard protect", "--path=", Nothing),
    a("secret-guard scope-agent", "--self --pid= --apply", Nothing),
    with("secret-guard arm", "--observe", "--observe --apply", Nothing),
    a("license refresh", "", Nothing),
    a("workspace-guard protect", "--apply", One),
];

/// The verbs the free CLI answers itself. Any other it hands to
/// `innerwarden-ctl`, as it hands what follows `host`.
const FREE_VERBS: &[&str] = &[
    "agents",
    "allow",
    "check",
    "contain",
    "contain-exec",
    "contain-gate",
    "dashboard",
    "demo",
    "dry-run",
    "enforce",
    "graph",
    "help",
    "hook",
    "install",
    "llm",
    "mcp",
    "monitor",
    "mute",
    "notify",
    "observe",
    "openclaw",
    "pause",
    "proxy",
    "resume",
    "self-update",
    "serve",
    "setup",
    "status",
    "uninstall",
    "update",
    "upgrade",
    "version",
];

/// Which of the guard's programs a word runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tool {
    Ctl,
    Sign,
    /// The free CLI, by its own names.
    Free,
    /// `iw`: the free CLI's short name, and Linux's wireless tool.
    Short,
    /// One of them, under a name that does not say which.
    Unsaid,
}

impl Tool {
    /// The tool a program's name says, without its folder and version.
    pub(super) fn named(name: &str) -> Option<Tool> {
        match name.strip_suffix(".exe").unwrap_or(name) {
            "innerwarden-ctl" => Some(Tool::Ctl),
            "innerwarden-config-sign" => Some(Tool::Sign),
            "innerwarden" | "iw-guard" => Some(Tool::Free),
            "iw" => Some(Tool::Short),
            _ => None,
        }
    }
}

/// Whether the words after `tool` start with the name of a command of the
/// Pro's: where any word of the line may be the program, a guard program's
/// name with other words after it is a mention (`docker run innerwarden x`).
pub(super) fn say_a_command(tool: Tool, words: &[Word]) -> bool {
    let first = words
        .iter()
        .find(|word| !word.text.starts_with('-') && !(tool != Tool::Sign && says(word, "host")));
    first.is_some_and(|first| {
        first.is_plain()
            && [CTL_READS, CTL_SET_UP, SIGN_READS, SIGN_SET_UP]
                .iter()
                .flat_map(|list| list.iter())
                .any(|command| command.path.split(' ').next() == Some(first.text.as_str()))
    })
}

/// Whether an agent may run `tool` with these words after it. `fed`: a
/// program before it adds words of its own at the end. What asks for help
/// is the caller's to know.
pub(super) fn agent_may_run(
    tool: Tool,
    words: &[Word],
    fed: bool,
    unseen: &dyn Fn(&Word) -> bool,
) -> bool {
    match tool {
        Tool::Ctl => listed(&[CTL_READS, CTL_SET_UP], words, fed, unseen),
        Tool::Sign => listed(&[SIGN_READS, SIGN_SET_UP], words, fed, unseen),
        // Linux's own `iw` has the short name of the free CLI.
        Tool::Short if starts_the_wireless_iw(words) => true,
        Tool::Free | Tool::Short => match words.first() {
            Some(verb) if says(verb, "host") => agent_may_run(Tool::Ctl, &words[1..], fed, unseen),
            Some(verb) if verb.is_plain() => {
                FREE_ANSWERS.contains(&verb.text.as_str())
                    || FREE_VERBS.contains(&verb.text.as_str())
                    // The free CLI hands every other line on, an option in
                    // front of the command included.
                    || agent_may_run(Tool::Ctl, words, fed, unseen)
            }
            // A verb the text does not show is read by the looks beside
            // this one ([`super::Look`]).
            _ => true,
        },
        Tool::Unsaid => [Tool::Ctl, Tool::Sign, Tool::Free]
            .into_iter()
            .any(|tool| agent_may_run(tool, words, fed, unseen)),
    }
}

/// The options the free CLI answers itself.
const FREE_ANSWERS: &[&str] = &["--help", "-h", "--version", "-V", "-v"];

/// Whether the words after `iw` start a command of Linux's wireless tool.
fn starts_the_wireless_iw(words: &[Word]) -> bool {
    const COMMANDS: [&str; 9] = [
        "dev", "phy", "wdev", "reg", "list", "event", "features", "commands", "help",
    ];
    words
        .iter()
        .find(|word| !says(word, "--debug"))
        .is_some_and(|word| {
            word.is_plain()
                && (COMMANDS.contains(&word.text.as_str()) || is_a_wireless_device(&word.text))
        })
}

/// Whether `name` is a wireless interface's or radio's (`wlan0`, `wlp3s0`,
/// `phy0`), which `iw` takes in front of a command.
fn is_a_wireless_device(name: &str) -> bool {
    (name.starts_with("wl") || name.starts_with("phy"))
        && name.contains(|c: char| c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Whether the shell may split what a substitution in `word` prints into
/// words the text does not show, an option among them: it stands outside
/// quotes, and is not a process number asked for ([`prints_numbers`]).
fn may_print_words(word: &Word) -> bool {
    !word.one_word && !word.substitutions.iter().all(|inner| prints_numbers(inner))
}

/// Whether the command line of a substitution prints numbers and nothing
/// else: `pgrep` or `pidof` without an option that prints names or another
/// separator, cut by `head` or `tail`; or `nproc`.
fn prints_numbers(inner: &str) -> bool {
    let line = crate::shell_words::read_line(inner);
    let mut commands = line.commands.iter();
    let program = |command: &crate::shell_words::Command| {
        let word = command.words.first().filter(|word| word.is_plain())?;
        let name = ["/usr/bin/", "/bin/"]
            .iter()
            .find_map(|folder| word.text.strip_prefix(folder))
            .unwrap_or(&word.text);
        (command.words.iter().all(Word::is_plain) && !name.contains('/')).then(|| name.to_string())
    };
    let first = commands.next().is_some_and(|command| {
        let options = || {
            command.words[1..]
                .iter()
                .filter(|word| word.text.starts_with('-'))
        };
        match program(command).as_deref() {
            Some("nproc") => true,
            Some("pgrep" | "pidof") => !options().any(|word| match word.text.strip_prefix("--") {
                Some(long) => long.starts_with(['d', 'l']) || long.starts_with("sep"),
                // `-S` is pidof's separator, `-d`, `-l` and `-a` pgrep's.
                None => word.text.contains(['a', 'l', 'd', 'S']),
            }),
            _ => false,
        }
    });
    first
        && commands.all(|command| {
            matches!(program(command).as_deref(), Some("head" | "tail"))
                && command.words[1..].iter().all(|word| {
                    let count = word.text.trim_start_matches('-').trim_start_matches('n');
                    count.chars().all(|c| c.is_ascii_digit())
                })
        })
}

fn says(word: &Word, text: &str) -> bool {
    word.is_plain() && word.text == text
}

/// Whether `word`, an option, is one of `options`; and whether the word
/// after it is its value. An option glued to a value the text does not show
/// (`--days=$N`) is the option it writes out.
fn option_of(word: &Word, options: &str) -> Option<bool> {
    let written = word
        .marks
        .iter()
        .take_while(|mark| **mark == Mark::Plain)
        .count();
    let shown: String = word.text.chars().take(written).collect();
    options.split_whitespace().find_map(|option| {
        let Some(name) = option.strip_suffix('=') else {
            return says(word, option).then_some(false);
        };
        let after = shown.strip_prefix(name)?;
        if after.is_empty() {
            return word.is_plain().then_some(true);
        }
        // `-tsigma` is `-t sigma`.
        (after.starts_with('=') || !name.starts_with("--")).then_some(false)
    })
}

/// Whether the words are a command of `lists`, with nothing but what is
/// written beside it.
fn listed(lists: &[&[Allowed]], words: &[Word], fed: bool, unseen: &dyn Fn(&Word) -> bool) -> bool {
    let commands = || lists.iter().flat_map(|list| list.iter());
    let mut path = String::new();
    let mut here: Option<&Allowed> = None;
    let mut below = true;
    let mut taken = false;
    let mut has_it = false;
    let mut at = 0;
    while let Some(word) = words.get(at) {
        at += 1;
        // Before the command is known, a word that shows none is read by the
        // looks beside this one. No option changes what `get` does: it reads.
        let changes = here.is_some_and(|command| !command.path.starts_with("get "));
        if may_print_words(word) || changes && unseen(word) {
            return false;
        }
        let options = here.map_or("", |command| command.options);
        if let Some(value) = option_of(word, options).or_else(|| option_of(word, EVERY_COMMAND)) {
            has_it |= here.is_some_and(|command| says(word, command.only_with));
            if value {
                let several = |word| may_print_words(word) || changes && unseen(word);
                if words.get(at).is_some_and(several) {
                    return false;
                }
                at += 1;
            }
            continue;
        }
        if word.is_plain() && word.text.starts_with('-') && word.text != "--" {
            // `--version` before any command prints it.
            return path.is_empty() && matches!(word.text.as_str(), "--version" | "-V");
        }
        // `help config`, `trust help add`: only where a command's name goes.
        if below && says(word, "help") {
            return true;
        }
        // `sed 's/sudo innerwarden-ctl //'` read as a line: no command.
        if path.is_empty() && says(word, "//") && at == words.len() {
            return true;
        }
        if below && word.is_plain() && word.text != "--" {
            // `daily`, `quick` and `day` are a menu of the same reads.
            if path.is_empty() && matches!(word.text.as_str(), "daily" | "quick" | "day") {
                return daily(lists, &words[at..], fed, unseen);
            }
            let longer = if path.is_empty() {
                word.text.clone()
            } else {
                format!("{path} {}", word.text)
            };
            let exact = commands().find(|command| command.path == longer);
            let group = commands().any(|command| {
                command
                    .path
                    .strip_prefix(&longer)
                    .is_some_and(|rest| rest.starts_with(' '))
            });
            if exact.is_some() || group {
                (path, here, below) = (longer, exact, group);
                continue;
            }
        }
        match here.map(|command| command.takes) {
            Some(Takes::Rest) => return true,
            Some(Takes::One) if !taken && word.text != "--" => taken = true,
            _ => return false,
        }
    }
    let Some(command) = here else {
        // The tool alone prints what it can do; a group alone may open a
        // menu that changes things.
        return path.is_empty() && !fed;
    };
    let whole = command.only_with.is_empty() || has_it;
    // Words added at the end could name a command below a group, or an
    // option of a set-up line.
    whole && !(fed && (below || command.path == "action" || !command.only_with.is_empty()))
}

/// The words after `daily`: one of its own names for a read, or `agent` and
/// what the reads have after it.
fn daily(lists: &[&[Allowed]], words: &[Word], fed: bool, unseen: &dyn Fn(&Word) -> bool) -> bool {
    let options = words
        .iter()
        .take_while(|word| option_of(word, EVERY_COMMAND).is_some())
        .count();
    let words = &words[options..];
    let Some(first) = words.first() else {
        return !fed;
    };
    let read = match first.text.as_str() {
        "threats" => "incidents",
        "actions" => "decisions",
        "status" | "report" | "doctor" | "agent" => first.text.as_str(),
        _ => return first.is_plain() && is_help(first),
    };
    let mut words = words.to_vec();
    words[0].marks = vec![Mark::Plain; read.len()];
    words[0].text = read.to_string();
    first.is_plain() && listed(lists, &words, fed, unseen)
}

/// The longest command written out for the person to copy.
const LONGEST_WRITTEN: usize = 300;

/// `tool` and its words as a line a shell reads back to the same words, for
/// the person to copy. None when a word is not shown whole, holds a
/// character a person may not see for what it is, or looks like a secret.
/// The value of an option that names one is left for the person to fill in.
pub(super) fn written_out(tool: Tool, words: &[Word], sudo: bool) -> Option<String> {
    let (name, words) = match tool {
        Tool::Ctl => ("innerwarden-ctl", words),
        Tool::Sign => ("innerwarden-config-sign", words),
        // The free CLI hands its words to the Pro's, with or without `host`.
        Tool::Free | Tool::Short if words.first().is_some_and(|word| says(word, "host")) => {
            ("innerwarden-ctl", &words[1..])
        }
        Tool::Free | Tool::Short => ("innerwarden-ctl", words),
        Tool::Unsaid => return None,
    };
    let mut line = String::from(if sudo { "sudo " } else { "" });
    line.push_str(name);
    // The words shown as they came: a value filled in is no secret.
    let mut kept = String::new();
    let mut fill_in = false;
    for word in words {
        let safe = word.is_plain() && word.text.chars().all(|c| c == ' ' || c.is_ascii_graphic());
        if !safe {
            return None;
        }
        line.push(' ');
        let (option, value) = match word.text.split_once('=') {
            Some((option, _)) if option.starts_with("--") => (option, true),
            _ => (word.text.as_str(), false),
        };
        if std::mem::take(&mut fill_in) {
            line.push_str(FILL_IN);
        } else if names_a_secret(option) && value {
            line.push_str(option);
            line.push('=');
            line.push_str(FILL_IN);
        } else {
            fill_in = names_a_secret(option);
            line.push_str(&quoted(&word.text));
            if !fill_in {
                kept.push(' ');
                kept.push_str(&word.text);
            }
        }
    }
    let shown = line.len() <= LONGEST_WRITTEN && crate::redact::redact_secrets(&kept).count == 0;
    shown.then_some(line)
}

/// What stands for a secret's value in a line for the person.
const FILL_IN: &str = "YOUR_VALUE";

/// An option whose value is a secret, not the file that holds it.
fn names_a_secret(option: &str) -> bool {
    let option = option.to_ascii_lowercase();
    option.starts_with("--")
        && !option.ends_with("-file")
        && ["token", "secret", "password", "key", "webhook", "url"]
            .iter()
            .any(|name| option.contains(name))
}

/// `text` as one word of a shell.
fn quoted(text: &str) -> String {
    let bare = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if bare {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}
