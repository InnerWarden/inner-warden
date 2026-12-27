//! Scripts and lines that run where this host's folders are not: on another
//! host through `ssh`, or in a container through `docker exec` and `kubectl
//! exec`.
//!
//! A folder such a line names is that system's. That one of them is not here
//! says nothing about what a step before put there, so the reading of git
//! work trees ([`crate::threats::on_another_host`]) leaves that doubt out.
//! What the line itself says (a git setting that runs a program, a hook
//! written and used, an include) is read by its own rules and stands.
//!
//! [`super::goes_to_other_hosts`] tells where every `ssh` of a line is
//! known to leave this host. Here it is asked the other way: a line is taken
//! for one of another host unless something written says that it comes back
//! to this one, or that the program is not the client. Measured 2026-12-27:
//! a name of `.ssh` or `/etc` elsewhere on the line, a `PATH=`, `timeout
//! ssh`, `ssh` in a function or `ssh "$h"` in a loop made `touch ~/m; cd
//! ~/src/x && git pull` on the other host a refusal, and so did any script
//! handed as a here-document; Community 1.6.20 ran them.

use super::ssh_client::{client_settings, setting_leaves, SSH_PLAIN, SSH_VALUED};
use super::{
    basename, collect_nodes_of_kind, command_arguments, command_words, effective_command_words,
    heredoc_body_expands, heredoc_owner, node_text, normalized_command_name, parse_bash,
    shell_word, GIT_HOOKS,
};
use std::cell::{OnceCell, RefCell};
use std::ops::Range;

/// The kinds of node a word of a line is.
const WORDS: &[&str] = &["word", "string", "raw_string", "concatenation", "number"];

/// Commands whose last word is a file they write.
const PUTS_A_FILE: &[&str] = &["cp", "mv", "ln", "install", "tee"];

/// A parsed line, and what is asked of the whole of it, each once: a line may
/// hold many `ssh`.
struct Whole<'t> {
    root: tree_sitter::Node<'t>,
    line: &'t str,
    /// Whether each program asked for is the system's ([`Whole::is_own`]).
    own: RefCell<Vec<(String, bool)>>,
    /// Whether a word names this host ([`a_word_names_this_host`]).
    names_here: OnceCell<bool>,
    /// The client's settings.
    settings: OnceCell<Vec<(String, String)>>,
}

impl<'t> Whole<'t> {
    fn of(root: tree_sitter::Node<'t>, line: &'t str) -> Self {
        Whole {
            root,
            line,
            own: RefCell::default(),
            names_here: OnceCell::new(),
            settings: OnceCell::new(),
        }
    }

    /// Whether `written`, a program named `name`, is the system's own as far
    /// as the line says: named alone or in a folder of the system's, and not
    /// made another by the line ([`made_another_program`]).
    fn is_own(&self, written: &str, name: &str) -> bool {
        let written = shell_word(written);
        if written.contains('/')
            && !["/usr/", "/bin/", "/opt/homebrew/bin/", "/snap/bin/"]
                .iter()
                .any(|folder| written.starts_with(folder))
        {
            return false;
        }
        let known = |own: &Vec<(String, bool)>| {
            own.iter()
                .find(|(asked, _)| asked == name)
                .map(|(_, own)| *own)
        };
        if let Some(own) = known(&self.own.borrow()) {
            return own;
        }
        let own = !made_another_program(self.root, self.line, name);
        self.own.borrow_mut().push((name.to_string(), own));
        own
    }
}

/// The settings that say where a connection goes.
const SAYS_WHERE: &[&str] = &["hostname", "proxycommand"];

/// What names a git setting, a hook or a file of settings git runs a program
/// from.
const GIT_RUNS_FROM: &[&str] = &[
    "hookspath",
    "fsmonitor",
    "sshcommand",
    "include.path",
    "includeif",
    "alias.",
    ".git/hooks",
    ".git/config",
];

/// Whether `script` names a setting or a hook git runs a program from: the
/// line then shows what its git may run, and no doubt is left out for it. A
/// hook is named by its own name and a folder of hooks, however that folder
/// is found (`$(git rev-parse --git-dir)/hooks/post-merge`, `d=$(...)/hooks;
/// ... > $d/post-merge`).
fn names_what_git_runs(script: &str) -> bool {
    let lower = script.to_ascii_lowercase();
    GIT_RUNS_FROM.iter().any(|name| lower.contains(name))
        || (lower.contains("hooks") && GIT_HOOKS.iter().any(|hook| lower.contains(hook)))
}

/// Whether the lines the `ssh` commands of `line` run are another host's:
/// there is one, nothing written brings one back here
/// ([`leaves_this_host`]), and the line names nothing git runs a program
/// from ([`names_what_git_runs`]).
pub(crate) fn may_run_on_another_host(line: &str) -> bool {
    if !line.contains("ssh") || names_what_git_runs(line) {
        return false;
    }
    let Some(tree) = parse_bash(line) else {
        return false;
    };
    let root = tree.root_node();
    if root.has_error() {
        return false;
    }
    let mut commands = Vec::new();
    collect_nodes_of_kind(root, "command", &mut commands, 0);
    let whole = Whole::of(root, line);
    let mut seen = false;
    for command in commands {
        let Some(words) = command_words(command, line.as_bytes()) else {
            continue;
        };
        let Some(effective) = effective_command_words(&words, 0) else {
            continue;
        };
        if effective
            .first()
            .is_some_and(|name| normalized_command_name(name) == "ssh")
        {
            if !leaves_this_host(&whole, effective) {
                return false;
            }
            seen = true;
        }
    }
    seen
}

/// What `line` runs here, and the scripts it hands another system as
/// here-documents: the line with the text of each such script blanked (all
/// but the substitutions this shell expands in it), and the scripts. `None`
/// where there is none, or the line does not parse whole.
pub(crate) fn scripts_run_elsewhere(line: &str) -> Option<(String, Vec<String>)> {
    if !line.contains("<<")
        || !["ssh", "docker", "podman", "kubectl"]
            .iter()
            .any(|n| line.contains(n))
    {
        return None;
    }
    let tree = parse_bash(line)?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }
    let source = line.as_bytes();
    let mut bodies = Vec::new();
    collect_nodes_of_kind(root, "heredoc_body", &mut bodies, 0);
    let whole = Whole::of(root, line);
    let mut here = source.to_vec();
    let mut scripts = Vec::new();
    for body in bodies {
        if !reader_is_elsewhere(&whole, body) {
            continue;
        }
        let range = body.byte_range();
        let script = line.get(range.clone())?;
        if names_what_git_runs(script) {
            continue;
        }
        scripts.push(script.to_string());
        for byte in &mut here[range] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        if heredoc_body_expands(body, source) {
            let mut runs = Vec::new();
            collect_nodes_of_kind(body, "command_substitution", &mut runs, 0);
            for run in runs.iter().map(tree_sitter::Node::byte_range) {
                here[run.clone()].copy_from_slice(&source[run]);
            }
        }
    }
    if scripts.is_empty() {
        return None;
    }
    Some((String::from_utf8(here).ok()?, scripts))
}

/// Whether what reads the here-document `body` runs on another system: the
/// command it is written after, or the one a bare `cat` pipes it into.
fn reader_is_elsewhere(whole: &Whole<'_>, body: tree_sitter::Node<'_>) -> bool {
    let Some(owner) = heredoc_owner(body) else {
        return false;
    };
    if runs_elsewhere(whole, owner) {
        return true;
    }
    if command_words(owner, whole.line.as_bytes()).is_none_or(|words| words != ["cat"]) {
        return false;
    }
    // `cat <<E | ssh h sh`: the grammar hangs the pipeline in the redirect.
    let Some(redirect) = body.parent() else {
        return false;
    };
    let mut cursor = redirect.walk();
    let pipeline = redirect
        .named_children(&mut cursor)
        .find(|child| child.kind() == "pipeline");
    let next = pipeline.and_then(|pipeline| pipeline.named_child(0));
    next.is_some_and(|next| next.kind() == "command" && runs_elsewhere(whole, next))
}

/// Whether `command` runs what it is handed on another host or in a
/// container.
fn runs_elsewhere(whole: &Whole<'_>, command: tree_sitter::Node<'_>) -> bool {
    let Some(words) = command_words(command, whole.line.as_bytes()) else {
        return false;
    };
    let Some(effective) = effective_command_words(&words, 0) else {
        return false;
    };
    let Some(name) = effective.first().map(|name| normalized_command_name(name)) else {
        return false;
    };
    match name.as_str() {
        "ssh" => leaves_this_host(whole, effective),
        "docker" | "podman" | "kubectl" => {
            whole.is_own(&effective[0], &name) && runs_in_a_container(&effective[1..])
        }
        _ => false,
    }
}

/// Whether the words after `docker` or `kubectl` are an `exec`: the first
/// that is no option, `compose` read past. An option before it is one that
/// holds its value, or takes the next word.
fn runs_in_a_container(arguments: &[String]) -> bool {
    let mut words = arguments.iter().map(|word| shell_word(word));
    while let Some(word) = words.next() {
        match word.as_str() {
            "exec" => return true,
            "compose" | "container" => {}
            "-n" | "--namespace" | "-f" | "--file" | "-p" | "--project-name" | "-H" | "--host"
            | "-c" | "--context" | "--kubeconfig" => {
                words.next();
            }
            option if option.starts_with('-') => {}
            _ => return false,
        }
    }
    false
}

/// Whether `ssh`, run as `effective`, goes to another host as far as the
/// line says. It does not where a name or an address of this host is written
/// as its destination, as the value of the variable that is one, or in a
/// setting of the client, and where the line makes `ssh` another program.
/// What is only not known (a variable the line does not set, a file of
/// settings, a `PATH`) does not bring it back.
fn leaves_this_host(whole: &Whole<'_>, effective: &[String]) -> bool {
    let line = whole.line;
    if !whole.is_own(&effective[0], "ssh") {
        return false;
    }
    let arguments: Vec<String> = effective[1..].iter().map(|word| shell_word(word)).collect();
    let Some((destination, settings)) = destination_of(&arguments) else {
        return false;
    };
    let host = host_of(&destination);
    if names_this_host(host) || settings.iter().any(|setting| comes_back(setting)) {
        return false;
    }
    if host.contains(['$', '`'])
        && (host.contains("HOSTNAME")
            || *whole
                .names_here
                .get_or_init(|| a_word_names_this_host(whole.root, line)))
    {
        return false;
    }
    // Settings the line may write, with this host in them.
    if (line.contains(".ssh/config")
        || line.contains("ssh_config")
        || arguments.iter().any(|a| a.starts_with("-F")))
        && ["localhost", "127.", "::1", "0.0.0.0"]
            .iter()
            .any(|name| line.contains(name))
    {
        return false;
    }
    !settings_bring_back(
        whole
            .settings
            .get_or_init(|| client_settings().unwrap_or_default()),
        host,
    )
}

/// The destination among the words after `ssh`, and the values of its `-o`.
/// `None` for an option not known, with which `ssh` runs nothing.
fn destination_of(arguments: &[String]) -> Option<(String, Vec<String>)> {
    let mut destination: Option<String> = None;
    let mut settings = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            continue;
        }
        if word.len() > 1 && word.starts_with('-') {
            for (at, letter) in word[1..].char_indices() {
                if SSH_VALUED.contains(letter) {
                    let glued = &word[1 + at + letter.len_utf8()..];
                    let value = if glued.is_empty() {
                        words.next().cloned().unwrap_or_default()
                    } else {
                        glued.to_string()
                    };
                    if letter == 'o' {
                        settings.push(value);
                    }
                    break;
                }
                if !SSH_PLAIN.contains(letter) {
                    return None;
                }
            }
            continue;
        }
        if destination.is_some() {
            break;
        }
        destination = Some(word.clone());
    }
    destination.map(|destination| (destination, settings))
}

/// The host of a destination: `user@host`, `ssh://user@host:22`.
fn host_of(destination: &str) -> &str {
    let written = destination.strip_prefix("ssh://").unwrap_or(destination);
    written.rsplit('@').next().unwrap_or(written)
}

/// Whether `host` is written out and is a name or an address of this host.
fn names_this_host(host: &str) -> bool {
    if !host.contains(|c: char| c.is_ascii_alphanumeric())
        || host.contains(['$', '`', '*', '?', '{', '(', '%', '\\', '/', ' '])
    {
        return false;
    }
    let url = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("ssh://[{host}]/")
    } else {
        format!("ssh://{host}/")
    };
    crate::mcp_proxy::remote::is_local_url(&url)
}

/// Whether a setting of the client (`Name=value`, `Name value`) names this
/// host as where the connection goes, or through what.
fn comes_back(setting: &str) -> bool {
    let (name, value) = setting
        .trim()
        .split_once(['=', ' ', '\t'])
        .unwrap_or((setting, ""));
    SAYS_WHERE.contains(&name.to_ascii_lowercase().as_str())
        && !value.contains(['$', '`'])
        && !setting_leaves(setting)
}

/// Whether the client's own settings, the person's or the system's, send a
/// connection to `host` back here. Settings that cannot be read, and what a
/// `Match` tests, are not known to.
fn settings_bring_back(settings: &[(String, String)], host: &str) -> bool {
    let bare = host.split(':').next().unwrap_or(host).to_lowercase();
    let mut applies = true;
    settings.iter().any(|(key, value)| {
        match key.as_str() {
            "host" => {
                applies = value
                    .to_lowercase()
                    .split_whitespace()
                    .map(|pattern| pattern.trim_matches('"'))
                    .any(|pattern| crate::threats::glob_matches(pattern, &bare));
            }
            "match" => applies = false,
            _ => {}
        }
        applies && comes_back(&format!("{key}={value}"))
    })
}

/// Whether a word of the line, alone and not one of a line handed on, names
/// this host: what a variable that is a destination may hold (`H=localhost;
/// ssh "$H"`, `for h in 127.0.0.1`, `H=$(hostname)`, `go localhost '...'`).
fn a_word_names_this_host(root: tree_sitter::Node<'_>, line: &str) -> bool {
    words_of(root, line).iter().any(|(node, word)| {
        let set = node
            .parent()
            .is_some_and(|parent| parent.kind() == "variable_assignment");
        // A number alone is a count, unless a variable is set to it.
        let number = !set && word.chars().all(|c| c.is_ascii_digit());
        word == "hostname" || (!number && names_this_host(host_of(word)))
    })
}

/// Whether the line makes the program `name` another one: a function or an
/// alias of that name, or a file so named put somewhere.
fn made_another_program(root: tree_sitter::Node<'_>, line: &str, name: &str) -> bool {
    let source = line.as_bytes();
    let mut functions = Vec::new();
    collect_nodes_of_kind(root, "function_definition", &mut functions, 0);
    if functions.iter().any(|function| {
        function
            .child_by_field_name("name")
            .is_none_or(|named| normalized_command_name(&node_text(named, source)) == name)
    }) {
        return true;
    }
    let mut commands = Vec::new();
    collect_nodes_of_kind(root, "command", &mut commands, 0);
    for command in commands {
        let Some(words) = command_words(command, source) else {
            continue;
        };
        let Some(effective) = effective_command_words(&words, 0) else {
            continue;
        };
        let program = effective
            .first()
            .map(|word| normalized_command_name(word))
            .unwrap_or_default();
        let rest = effective.get(1..).unwrap_or_default();
        let made = match program.as_str() {
            "alias" => rest
                .iter()
                .any(|word| shell_word(word).split('=').next() == Some(name)),
            "hash" | "enable" => rest.iter().any(|word| shell_word(word) == name),
            program if PUTS_A_FILE.contains(&program) => {
                rest.iter().any(|word| basename(&shell_word(word)) == name)
            }
            _ => false,
        };
        if made {
            return true;
        }
    }
    let mut redirects = Vec::new();
    collect_nodes_of_kind(root, "file_redirect", &mut redirects, 0);
    redirects.iter().any(|redirect| {
        redirect
            .child_by_field_name("destination")
            .is_some_and(|to| basename(&shell_word(&node_text(to, source))) == name)
    })
}

/// The words of a line, quotes taken off, each once and whole, but for those
/// an `ssh` hands another host.
fn words_of<'t>(root: tree_sitter::Node<'t>, line: &str) -> Vec<(tree_sitter::Node<'t>, String)> {
    let source = line.as_bytes();
    let mut commands = Vec::new();
    collect_nodes_of_kind(root, "command", &mut commands, 0);
    let mut handed: Vec<Range<usize>> = Vec::new();
    for command in commands {
        let Some(words) = command_words(command, source) else {
            continue;
        };
        let Some(effective) = effective_command_words(&words, 0) else {
            continue;
        };
        if effective
            .first()
            .is_none_or(|name| normalized_command_name(name) != "ssh")
        {
            continue;
        }
        let unquoted: Vec<String> = effective[1..].iter().map(|word| shell_word(word)).collect();
        let Some(start) = super::ssh_client::ssh_command_start(&unquoted) else {
            continue;
        };
        let arguments = command_arguments(command);
        if let Some(first) = arguments.get(words.len() - effective.len() + start) {
            handed.push(first.start_byte()..command.end_byte());
        }
    }
    let mut found = Vec::new();
    let mut left = vec![root];
    while let Some(node) = left.pop() {
        if handed
            .iter()
            .any(|range| range.contains(&node.start_byte()))
        {
            continue;
        }
        if WORDS.contains(&node.kind()) {
            found.push((node, shell_word(&node_text(node, source))));
        } else if node.kind() != "heredoc_body" {
            let mut cursor = node.walk();
            left.extend(node.named_children(&mut cursor));
            continue;
        }
        // A substitution in a word runs commands of its own.
        let mut runs = Vec::new();
        collect_nodes_of_kind(node, "command_substitution", &mut runs, 0);
        left.extend(runs.into_iter().filter(|run| run.id() != node.id()));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FAILS ON REVERT of [`settings_bring_back`]: a name the client's own
    /// settings send back here is this host, and only that one.
    #[test]
    fn the_clients_settings_bring_a_name_back() {
        let set = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
            lines
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect()
        };
        let own = set(&[
            ("host", "mill"),
            ("hostname", "203.0.113.9"),
            ("host", "here near-*"),
            ("hostname", "127.0.0.1"),
            ("host", "hop"),
            ("proxycommand", "nc localhost 22"),
            ("host", "*"),
            ("user", "dev"),
        ]);
        for host in ["here", "HERE", "near-2", "hop"] {
            assert!(settings_bring_back(&own, host), "{host}");
        }
        for host in ["mill", "other"] {
            assert!(!settings_bring_back(&own, host), "{host}");
        }
        assert!(!settings_bring_back(&[], "mill"));
    }
}
