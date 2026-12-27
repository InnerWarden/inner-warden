//! Whether a script decodes text and runs what it decoded.
//!
//! What `base64 -d` gives is code nobody reading the script saw, so a script
//! that runs it was not shown whole, however much of its text was. Decoding a
//! certificate or an image to a file hides nothing. The two are told apart by
//! where the decoded text goes: what holds it is followed (a file, a
//! variable, a pipe, a function), and it runs when it reaches a program that
//! is not known to only show, move or measure what it is given. The doubt is
//! on the side of running.
//!
//! This is told to who asks ([`decoded_code_run`]); it is no refusal of the
//! guard's own.

use super::{
    collect_nodes_of_kind, command_arguments, effective_command_words, is_shell_name, node_text,
    normalized_command_name, parse_complete_tree, shell_word,
};
use std::collections::{BTreeSet, HashMap};
use tree_sitter::Node;

/// How many times what holds decoded text is looked for again: each pass
/// follows it one step further (`a=$(..)`, `b=$a`, `echo "$b" > f`).
const PASSES: usize = 12;

/// Shells in shells, and code in shells, read below the script.
const DEPTH: u8 = 3;

/// Programs that hand on what they are given: their output holds it.
const HANDS_ON: &[&str] = &[
    "echo", "printf", "cat", "tr", "sed", "grep", "egrep", "fgrep", "head", "tail", "sort", "cut",
    "jq", "tee", "base64", "base32", "gbase64", "basenc", "gunzip", "gzip", "zcat", "xz", "unxz",
    "xzcat", "bzip2", "bunzip2", "bzcat", "zstd", "zstdcat", "rev", "fold", "iconv", "openssl",
    "uniq", "xxd", "od", "hexdump", "uudecode", "strings", "paste", "nl", "tac",
];

/// Programs that run nothing of what they are given, and give none of it on.
const KEEPS: &[&str] = &[
    "test",
    "[",
    "[[",
    "rm",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "shasum",
    "md5sum",
    "md5",
    "b2sum",
    "cksum",
    "wc",
    "cmp",
    "diff",
    "stat",
    "ls",
    "chown",
    "chgrp",
    "touch",
    "mkdir",
    "file",
    "shred",
    "true",
    "false",
    ":",
    "unset",
    "sync",
    "du",
    "update-ca-certificates",
    "update-ca-trust",
    "return",
    "exit",
    "shift",
    "rmdir",
    "unlink",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "umask",
    "sleep",
];

/// Places a file runs from by being there.
const RUNS_BY_BEING_THERE: &[&str] = &[
    "bashrc",
    "zshrc",
    "zshenv",
    "zprofile",
    "profile",
    "bash_login",
    "bash_logout",
    "cron",
    "systemd",
    "/hooks/",
    "autostart",
    "LaunchAgents",
    "LaunchDaemons",
    "ld.so",
    "init.d",
    "rc.d",
    "rc.local",
    ".ssh/rc",
    "udev",
    "/bin/",
    "/sbin/",
    "sudoers",
    "config.fish",
    "conf.d",
];

/// Variables a program or the loader runs the value of.
const RUNS_BY_NAME: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "GIT_SSH_COMMAND",
    "EDITOR",
    "PAGER",
    "GIT_EXTERNAL_DIFF",
];

/// What code of another language decodes text with.
const CODE_DECODES: &[&str] = &[
    "b64decode",
    "b32decode",
    "b16decode",
    "b85decode",
    "a85decode",
    "decodebytes",
    "standard_b64",
    "urlsafe_b64",
    "fromhex",
    "unhexlify",
    "a2b_",
    "codecs.decode",
    "zlib.decompress",
    "gzip.decompress",
    "lzma.decompress",
    "bz2.decompress",
    "rot13",
    "rot_13",
    "marshal",
    "decode_base64",
    "MIME::Base64",
    "pack(",
    "pack ",
    "unpack",
    "Base64.decode",
    "decode64",
    "'base64'",
    "\"base64\"",
    "'hex'",
    "\"hex\"",
    "atob(",
    "fromCharCode",
    "chr(",
    ".chr",
    "[::-1]",
    "reverse",
];

/// What code of another language runs text, a file or a library with.
const CODE_RUNS: &[&str] = &[
    "exec",
    "eval",
    "compile(",
    "system",
    "popen",
    "subprocess",
    "spawn",
    "runpy",
    "import_module",
    "__import__",
    "ctypes",
    "CDLL",
    "dlopen",
    "chmod",
    "0o7",
    "0755",
    "0o755",
    "0700",
    "child_process",
    "Function(",
    "vm.",
    "require",
    "import(",
    "loads(",
    "types.",
    "qx",
    "pty.",
    "os.start",
    "load(",
];

/// The line of `text` whose decoded text the script runs, counted from 1.
/// `interpreter` names what runs the script when it is no shell.
pub(crate) fn decoded_code_run(text: &str, interpreter: Option<&str>) -> Option<usize> {
    match interpreter {
        Some(name) if !is_shell_name(name) => code_runs_what_it_decodes(text),
        _ => shell_runs_what_it_decodes(text, 0),
    }
}

fn line_of(source: &[u8], at: usize) -> usize {
    1 + source[..at.min(source.len())]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
}

/// A shell script, or a text one runs.
fn shell_runs_what_it_decodes(text: &str, depth: u8) -> Option<usize> {
    let tree = match parse_complete_tree(text) {
        Some(tree) => tree,
        // Not read: any sign of decoding is taken for it.
        None => {
            return text
                .lines()
                .position(|line| {
                    let words: Vec<String> = line.split_whitespace().map(shell_word).collect();
                    decodes(&words) || CODE_DECODES.iter().any(|sign| line.contains(sign))
                })
                .map(|at| at + 1)
        }
    };
    let mut script = Script::read(tree.root_node(), text.as_bytes(), depth);
    for _ in 0..PASSES {
        let before = script.holds.len();
        for command in script.commands.clone() {
            if script.follow(command) {
                return Some(line_of(script.source, command.start_byte()));
            }
        }
        if let Some(at) = script.follow_names() {
            return Some(line_of(script.source, at));
        }
        if script.holds.len() == before {
            return None;
        }
    }
    // It goes on being handed around: in doubt.
    script
        .commands
        .first()
        .map(|command| line_of(script.source, command.start_byte()))
}

/// How a command is given decoded text.
#[derive(Clone, Copy, PartialEq)]
enum Given {
    Input,
    Argument,
}

/// What a command does with decoded text.
#[derive(PartialEq)]
enum Does {
    Runs,
    HandsOn,
    Nothing,
}

struct Script<'tree, 'text> {
    source: &'text [u8],
    depth: u8,
    commands: Vec<Node<'tree>>,
    assignments: Vec<Node<'tree>>,
    loops: Vec<Node<'tree>>,
    /// The body of each function by its name.
    functions: HashMap<String, Node<'tree>>,
    /// The value of each name given one written out, once.
    values: HashMap<String, String>,
    /// What holds decoded text: `$name`, `name()` for a function that prints
    /// it, a path.
    holds: BTreeSet<String>,
}

impl<'tree, 'text> Script<'tree, 'text> {
    fn read(root: Node<'tree>, source: &'text [u8], depth: u8) -> Self {
        let collect = |kind: &str| {
            let mut nodes = Vec::new();
            collect_nodes_of_kind(root, kind, &mut nodes, 0);
            nodes
        };
        let assignments = collect("variable_assignment");
        let mut given: HashMap<String, Vec<Option<String>>> = HashMap::new();
        for assignment in &assignments {
            let Some(name) = assignment.child_by_field_name("name") else {
                continue;
            };
            let value = assignment
                .child_by_field_name("value")
                .map(|value| node_text(value, source))
                .filter(|value| !value.contains("$(") && !value.contains('`'))
                .map(|value| plain(&value));
            given
                .entry(node_text(name, source))
                .or_default()
                .push(value);
        }
        let values = given
            .into_iter()
            .filter_map(|(name, mut values)| match (values.len(), values.pop()) {
                (1, Some(Some(value))) if !value.contains(&format!("${name}")) => {
                    Some((name, value))
                }
                _ => None,
            })
            .collect();
        Self {
            source,
            depth,
            commands: collect("command"),
            loops: collect("for_statement"),
            functions: collect("function_definition")
                .into_iter()
                .filter_map(|function| {
                    let name = node_text(function.child_by_field_name("name")?, source);
                    Some((name, function))
                })
                .collect(),
            assignments,
            values,
            holds: BTreeSet::new(),
        }
    }

    /// `text` without quotes, with the values the script writes out in it.
    fn resolved(&self, text: &str) -> String {
        let mut text = plain(text);
        for _ in 0..6 {
            let mut out = String::with_capacity(text.len());
            let mut rest = text.as_str();
            let mut changed = false;
            while let Some(dollar) = rest.find('$') {
                out.push_str(&rest[..dollar]);
                let name = &rest[dollar + 1..];
                let end = name
                    .find(|c: char| !(c == '_' || c.is_ascii_alphanumeric()))
                    .unwrap_or(name.len());
                match self.values.get(&name[..end]) {
                    Some(value) if out.len() + value.len() < 4096 => {
                        out.push_str(value);
                        changed = true;
                    }
                    _ => {
                        out.push('$');
                        out.push_str(&name[..end]);
                    }
                }
                rest = &name[end..];
            }
            out.push_str(rest);
            text = out;
            if !changed {
                break;
            }
        }
        text
    }

    /// Whether `word`, as the script writes it, holds decoded text: by its
    /// name, by the file's, or as the folder or the pattern it is in.
    fn is_held(&self, word: &str) -> bool {
        if word.is_empty() || self.holds.is_empty() {
            return false;
        }
        let written = plain(word);
        let resolved = self.resolved(word);
        self.holds.iter().any(|held| {
            if held.starts_with('$') && !held.contains('/') {
                return names_variable(&written, held) || names_variable(&resolved, held);
            }
            if held.ends_with("()") {
                return false;
            }
            if resolved.contains(held.as_str()) {
                return true;
            }
            let (folder, name) = held.rsplit_once('/').unwrap_or(("", held));
            let last = resolved.rsplit('/').next().unwrap_or(&resolved);
            (name.len() > 1 && last == name)
                || (!folder.is_empty() && resolved.trim_end_matches('/') == folder)
                || (resolved.contains(['*', '?', '['])
                    && (folder.is_empty() || resolved.starts_with(folder)))
        })
    }

    fn hold_name(&mut self, name: &str) {
        self.holds.insert(format!("${name}"));
    }

    /// Whether a file at `path` runs by being there; it holds the text
    /// either way.
    fn hold_file(&mut self, path: &str) -> bool {
        let path = self.resolved(path);
        if matches!(path.as_str(), "" | "/dev/null" | "/dev/stderr") {
            return false;
        }
        let runs = RUNS_BY_BEING_THERE
            .iter()
            .any(|place| format!("/{path}").contains(place));
        self.holds.insert(path);
        runs
    }

    fn words(&self, command: Node<'tree>) -> Vec<String> {
        command
            .child_by_field_name("name")
            .into_iter()
            .chain(command_arguments(command))
            .map(|word| node_text(word, self.source))
            .collect()
    }

    /// The words of the command that runs in the end: past `sudo`, `env`,
    /// and a function of the script that runs what it is handed
    /// (`ignore rm "$f"`).
    fn effective(&self, words: &[String]) -> Vec<String> {
        let mut words = words.to_vec();
        for _ in 0..6 {
            let handed_on = words
                .first()
                .and_then(|name| self.functions.get(&plain(name)))
                .is_some_and(|body| node_text(*body, self.source).contains("\"$@\""));
            if handed_on && words.len() > 1 {
                words.remove(0);
                continue;
            }
            let shell_words: Vec<String> = words.iter().map(|word| shell_word(word)).collect();
            match effective_command_words(&shell_words, 0) {
                Some(rest) if !rest.is_empty() && rest.len() < words.len() => {
                    words = words.split_off(words.len() - rest.len());
                }
                _ => break,
            }
        }
        words
    }

    /// Follows decoded text into and out of one command; true when it runs.
    fn follow(&mut self, command: Node<'tree>) -> bool {
        let words = self.effective(&self.words(command));
        let Some(first) = words.first() else {
            return false;
        };
        let read: Vec<String> = words.iter().map(|word| shell_word(word)).collect();
        if self.runs_a_text_that_does(command, &read) {
            return true;
        }
        if self.is_held(first) {
            return true;
        }
        let mut gives = decodes(&read) || self.reads_itself(command, &read);
        if gives && self.hold_output_files(&read) {
            return true;
        }
        if self.holds.contains(&format!("{}()", plain(first))) {
            gives = true;
        }
        let input = self.inputs(command).iter().any(|word| self.is_held(word));
        for given in [
            input.then_some(Given::Input),
            words[1..]
                .iter()
                .any(|word| self.is_held(word))
                .then_some(Given::Argument),
        ]
        .into_iter()
        .flatten()
        {
            match self.given_to(&words, given) {
                Does::Runs => return true,
                Does::HandsOn => gives = true,
                Does::Nothing => {}
            }
        }
        gives && self.output_runs(command)
    }

    /// A shell or an interpreter handed text on the line that does it.
    fn runs_a_text_that_does(&self, command: Node<'tree>, words: &[String]) -> bool {
        let name = normalized_command_name(&words[0]);
        let shell = is_shell_name(&name) || name == "eval";
        if self.depth >= DEPTH || !(shell || interprets(&name)) {
            return false;
        }
        let mut texts: Vec<String> = words[1..].to_vec();
        let around = around(command);
        let mut bodies = Vec::new();
        collect_nodes_of_kind(around, "heredoc_body", &mut bodies, 0);
        texts.extend(bodies.iter().map(|body| node_text(*body, self.source)));
        texts.iter().any(|text| {
            if shell {
                text.contains(char::is_whitespace)
                    && shell_runs_what_it_decodes(text, self.depth + 1).is_some()
            } else {
                code_runs_what_it_decodes(text).is_some()
            }
        })
    }

    /// `tail -n +20 "$0" | tar xz`: the script takes a part of itself, which
    /// was not shown as what it is.
    fn reads_itself(&self, command: Node<'tree>, words: &[String]) -> bool {
        let name = normalized_command_name(&words[0]);
        matches!(
            name.as_str(),
            "tail" | "sed" | "awk" | "gawk" | "dd" | "unzip"
        ) && self.words(command)[1..]
            .iter()
            .chain(&self.inputs(command))
            .any(|word| {
                let word = self.resolved(word);
                names_variable(&word, "$0") || word.contains("BASH_SOURCE")
            })
    }

    /// `openssl enc -d -out f`, `uudecode -o f`, `xxd -r in out`.
    fn hold_output_files(&mut self, words: &[String]) -> bool {
        let mut files: Vec<String> = words
            .windows(2)
            .filter(|pair| matches!(pair[0].as_str(), "-out" | "-o" | "--output"))
            .map(|pair| pair[1].clone())
            .collect();
        if words.iter().any(|word| word == "xxd") {
            let mut operands = words
                .iter()
                .skip_while(|word| *word != "xxd")
                .skip(1)
                .filter(|word| !word.starts_with('-'));
            files.extend(operands.nth(1).cloned());
        }
        files.iter().any(|file| self.hold_file(file))
    }

    /// What `words` do with decoded text given `given`.
    fn given_to(&mut self, words: &[String], given: Given) -> Does {
        let name = normalized_command_name(&shell_word(&words[0]));
        let read: Vec<String> = words.iter().map(|word| shell_word(word)).collect();
        let operands: Vec<String> = words[1..]
            .iter()
            .filter(|word| !word.starts_with('-'))
            .cloned()
            .collect();
        match name.as_str() {
            "read" => {
                for name in operands {
                    self.hold_name(&plain(&name));
                }
                Does::Nothing
            }
            "tee" => {
                if operands.iter().any(|file| self.hold_file(file)) {
                    return Does::Runs;
                }
                Does::HandsOn
            }
            // The words of a trap run later; a clean-up runs nothing held.
            "trap" => {
                let only_removes = read.get(1).is_some_and(|text| {
                    text.trim_start().starts_with("rm ") && !text.contains([';', '&', '|', '`'])
                });
                if only_removes {
                    Does::Nothing
                } else {
                    Does::Runs
                }
            }
            "chmod" => {
                if read[1..].iter().any(|mode| lets_run(mode)) {
                    Does::Runs
                } else {
                    Does::Nothing
                }
            }
            "cp" | "mv" | "ln" | "install" | "rsync" => {
                if name == "install" && !installs_as_data(&read) {
                    return Does::Runs;
                }
                match operands.last().map(|to| self.hold_file(to)) {
                    Some(false) if operands.len() > 1 => Does::Nothing,
                    _ => Does::Runs,
                }
            }
            "dd" => {
                let to = read.iter().find_map(|word| word.strip_prefix("of="));
                match to.map(|to| self.hold_file(to)) {
                    Some(true) => Does::Runs,
                    Some(false) => Does::Nothing,
                    None => Does::HandsOn,
                }
            }
            "tar" | "bsdtar" | "unzip" | "7z" | "cpio" => {
                let into = read.windows(2).find_map(|pair| {
                    matches!(pair[0].as_str(), "-C" | "--directory" | "-d").then(|| pair[1].clone())
                });
                match into.map(|folder| self.hold_file(&folder)) {
                    Some(false) => Does::Nothing,
                    _ => Does::Runs,
                }
            }
            "gunzip" | "unxz" | "bunzip2" | "gzip" | "xz" | "bzip2" | "zstd"
                if given == Given::Argument =>
            {
                let opened: Vec<String> = operands
                    .iter()
                    .filter_map(|file| Some(file.rsplit_once('.')?.0.to_owned()))
                    .collect();
                if opened.iter().any(|file| self.hold_file(file)) {
                    return Does::Runs;
                }
                Does::HandsOn
            }
            // `sed s/x/y/e`, `sed -i`: the first runs, the second stays in
            // the file already held.
            _ if KEEPS.contains(&name.as_str()) => Does::Nothing,
            _ if HANDS_ON.contains(&name.as_str()) => Does::HandsOn,
            _ if self.only_shows(&name) => Does::HandsOn,
            _ => Does::Runs,
        }
    }

    /// Whether `name` is a function of the script that only prints.
    fn only_shows(&self, name: &str) -> bool {
        self.functions.get(name).is_some_and(|body| {
            let mut commands = Vec::new();
            collect_nodes_of_kind(*body, "command", &mut commands, 0);
            commands.iter().all(|command| {
                self.words(*command).first().is_some_and(|word| {
                    let word = shell_word(word);
                    HANDS_ON.contains(&word.as_str()) || KEEPS.contains(&word.as_str())
                })
            })
        })
    }

    /// What `command` reads as its input, as written: a file or a text.
    fn inputs(&self, command: Node<'tree>) -> Vec<String> {
        let mut found = Vec::new();
        let around = around(command);
        let mut cursor = around.walk();
        let mut own = command.walk();
        for redirect in around
            .named_children(&mut cursor)
            .chain(command.named_children(&mut own))
        {
            let text = node_text(redirect, self.source);
            match redirect.kind() {
                "file_redirect" => {
                    if let Some(file) = text
                        .trim_start_matches(|c: char| c.is_ascii_digit())
                        .strip_prefix('<')
                    {
                        found.push(file.trim_start_matches(['&', '>']).trim().to_owned());
                    }
                }
                "herestring_redirect" | "heredoc_redirect" => found.push(text),
                _ => {}
            }
        }
        found
    }

    /// Follows the output of `from`, which holds decoded text, up to what
    /// takes it; true when it runs.
    fn output_runs(&mut self, from: Node<'tree>) -> bool {
        let mut node = from;
        let mut kept = self.own_redirects(from);
        if kept.runs {
            return true;
        }
        while let Some(parent) = node.parent() {
            if kept.all {
                return false;
            }
            match parent.kind() {
                "pipeline" => {
                    let mut cursor = parent.walk();
                    let after: Vec<Node<'tree>> = parent
                        .named_children(&mut cursor)
                        .filter(|stage| stage.start_byte() >= node.end_byte())
                        .collect();
                    for stage in after {
                        let mut commands = Vec::new();
                        collect_nodes_of_kind(stage, "command", &mut commands, 0);
                        // `| while read x; do`, `| ( cat; sh )`: each of its
                        // commands may read it.
                        let mut hands_on = commands.is_empty();
                        for command in commands {
                            let words = self.effective(&self.words(command));
                            if words.is_empty() {
                                return true;
                            }
                            match self.given_to(&words, Given::Input) {
                                Does::Runs if stage.kind() == "command" || reads_input(&words) => {
                                    return true
                                }
                                Does::Runs | Does::Nothing => {}
                                Does::HandsOn => hands_on = true,
                            }
                            kept = self.own_redirects(command);
                            if kept.runs {
                                return true;
                            }
                        }
                        if !hands_on || kept.all {
                            return false;
                        }
                    }
                }
                "redirected_statement" => {
                    kept = self.redirects_of(parent);
                    if kept.runs {
                        return true;
                    }
                }
                "command_substitution" | "process_substitution" => {
                    return self.substituted_runs(parent)
                }
                "function_definition" => {
                    if let Some(name) = parent.child_by_field_name("name") {
                        let name = node_text(name, self.source);
                        self.holds.insert(format!("{name}()"));
                    }
                    return false;
                }
                _ => {}
            }
            node = parent;
        }
        false
    }

    fn own_redirects(&mut self, command: Node<'tree>) -> Redirected {
        self.redirects_of(command)
    }

    /// Where the redirections written at `node` send its output.
    fn redirects_of(&mut self, node: Node<'tree>) -> Redirected {
        let mut cursor = node.walk();
        let files: Vec<String> = node
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "file_redirect")
            .map(|child| node_text(child, self.source))
            .collect();
        let mut done = Redirected::default();
        for text in files {
            let to = text.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
            let errors_only = text.starts_with('2');
            let Some(to) = to.strip_prefix('>') else {
                continue;
            };
            let to = to.trim_start_matches(['>', '|']).trim();
            if to.starts_with('&') || errors_only {
                continue;
            }
            // `> >(sh)`.
            if to.starts_with(">(") {
                done.runs = true;
                return done;
            }
            done.runs |= self.hold_file(to);
            done.all = true;
        }
        done
    }

    /// What takes `$(...)` or `<(...)` that holds decoded text.
    fn substituted_runs(&mut self, substitution: Node<'tree>) -> bool {
        let mut node = substitution;
        while let Some(parent) = node.parent() {
            match parent.kind() {
                "variable_assignment" => {
                    let Some(name) = parent.child_by_field_name("name") else {
                        return true;
                    };
                    let name = node_text(name, self.source);
                    let name = name.split('[').next().unwrap_or(&name).to_owned();
                    self.hold_name(&name);
                    return RUNS_BY_NAME.contains(&name.as_str());
                }
                "command" => {
                    let words = self.effective(&self.words(parent));
                    let named = parent
                        .child_by_field_name("name")
                        .is_none_or(|name| node.start_byte() < name.end_byte());
                    if named || words.is_empty() {
                        return true;
                    }
                    return match self.given_to(&words, Given::Argument) {
                        Does::Runs => true,
                        Does::HandsOn => self.output_runs(parent),
                        Does::Nothing => false,
                    };
                }
                "herestring_redirect" | "heredoc_redirect" | "file_redirect" => {
                    let Some(statement) = parent.parent() else {
                        return true;
                    };
                    let mut commands = Vec::new();
                    collect_nodes_of_kind(statement, "command", &mut commands, 0);
                    let Some(command) = commands.first().copied() else {
                        return true;
                    };
                    let words = self.effective(&self.words(command));
                    if words.is_empty() {
                        return true;
                    }
                    return match self.given_to(&words, Given::Input) {
                        Does::Runs => true,
                        Does::HandsOn => self.output_runs(command),
                        Does::Nothing => false,
                    };
                }
                "for_statement" => {
                    if let Some(name) = parent.child_by_field_name("variable") {
                        let name = node_text(name, self.source);
                        self.hold_name(&name);
                    }
                    return false;
                }
                "test_command" | "case_statement" | "arithmetic_expansion" => return false,
                _ => node = parent,
            }
        }
        true
    }

    /// Names given what is held (`b=$a`, `for f in "$d"/*`); where one of
    /// them runs by its name, the place.
    fn follow_names(&mut self) -> Option<usize> {
        for assignment in self.assignments.clone() {
            let (Some(name), Some(value)) = (
                assignment.child_by_field_name("name"),
                assignment.child_by_field_name("value"),
            ) else {
                continue;
            };
            let value = node_text(value, self.source);
            // A substitution is followed by its own commands.
            if value.contains("$(") || value.contains('`') || !self.is_held(&value) {
                continue;
            }
            let name = node_text(name, self.source);
            let name = name.split('[').next().unwrap_or(&name).to_owned();
            if RUNS_BY_NAME.contains(&name.as_str()) {
                return Some(assignment.start_byte());
            }
            self.hold_name(&name);
        }
        for each in self.loops.clone() {
            let Some(name) = each.child_by_field_name("variable") else {
                continue;
            };
            let mut cursor = each.walk();
            let held = each
                .children_by_field_name("value", &mut cursor)
                .any(|word| self.is_held(&node_text(word, self.source)));
            if held {
                let name = node_text(name, self.source);
                self.hold_name(&name);
            }
        }
        None
    }
}

/// What the redirections of a command do with its output.
#[derive(Default)]
struct Redirected {
    /// It goes to a file, and no further.
    all: bool,
    /// It goes where it runs.
    runs: bool,
}

/// The statement that carries the redirections of `command`.
fn around(command: Node<'_>) -> Node<'_> {
    command
        .parent()
        .filter(|parent| parent.kind() == "redirected_statement")
        .unwrap_or(command)
}

/// `word` as written, without its quotes, `${n}` as `$n`.
fn plain(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at]);
        let inner = &rest[at + 2..];
        match inner.find('}') {
            Some(end) => {
                out.push('$');
                out.push_str(&inner[..end]);
                rest = &inner[end + 1..];
            }
            None => {
                out.push('$');
                rest = inner;
            }
        }
    }
    out.push_str(rest);
    out.retain(|c| !matches!(c, '"' | '\'' | '\\'));
    out
}

/// Whether `text` reads the variable `held` (`$name`).
fn names_variable(text: &str, held: &str) -> bool {
    text.match_indices(held).any(|(at, _)| {
        !text[at + held.len()..].starts_with(|c: char| c == '_' || c.is_ascii_alphanumeric())
    })
}

/// Whether a compound stage's command with these words reads its input.
fn reads_input(words: &[String]) -> bool {
    let name = normalized_command_name(&shell_word(&words[0]));
    words.len() == 1 && (is_shell_name(&name) || interprets(&name))
        || words[1..]
            .iter()
            .any(|word| word == "-" || word == "/dev/stdin")
}

fn interprets(name: &str) -> bool {
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    matches!(
        name,
        "python" | "perl" | "ruby" | "node" | "nodejs" | "php" | "deno" | "bun" | "lua"
    )
}

/// Whether a mode lets the file run (`+x`, `u+rwx`, `755`).
fn lets_run(mode: &str) -> bool {
    if mode.starts_with('/') || mode.starts_with('.') || mode.starts_with('$') {
        return mode.starts_with('$');
    }
    let octal = mode.len() >= 3 && mode.bytes().all(|byte| byte.is_ascii_digit());
    if octal {
        return mode[mode.len() - 3..]
            .bytes()
            .any(|digit| (digit - b'0') % 2 == 1);
    }
    mode.split(',').any(|clause| {
        clause
            .split_once(['+', '='])
            .is_some_and(|(_, letters)| letters.contains(['x', 'X', 's']))
    })
}

/// Whether an `install` says a mode that lets nothing run.
fn installs_as_data(words: &[String]) -> bool {
    words.iter().enumerate().any(|(at, word)| {
        let mode = word
            .strip_prefix("--mode=")
            .or_else(|| word.strip_prefix("-m").filter(|mode| !mode.is_empty()))
            .or_else(|| (word == "-m").then(|| words.get(at + 1).map(String::as_str))?);
        mode.is_some_and(|mode| !mode.is_empty() && !lets_run(mode))
    })
}

/// Whether the words decode what they are given: `base64 -d`, `openssl enc
/// -d`, `xxd -r`, `uudecode`, a `tr` that puts letters in place of others,
/// `rev`, a `printf` of bytes that spell words.
fn decodes(words: &[String]) -> bool {
    words.iter().enumerate().any(|(at, word)| {
        let rest = &words[at + 1..];
        let short = |letters: &[char]| {
            rest.iter().any(|option| {
                option.starts_with('-') && !option.starts_with("--") && option.contains(letters)
            })
        };
        match normalized_command_name(word).as_str() {
            "base64" | "base32" | "gbase64" | "basenc" => {
                short(&['d', 'D']) || rest.iter().any(|option| option.starts_with("--d"))
            }
            "openssl" => rest.iter().any(|option| option == "-d"),
            "xxd" => short(&['r']),
            "uudecode" | "ascii85" | "base58" => true,
            "rev" => at == 0,
            "tr" => at == 0 && puts_other_letters(rest),
            "printf" | "echo" => at == 0 && rest.iter().any(|text| spells_bytes(text)),
            _ => false,
        }
    })
}

/// `tr 'A-Za-z' 'N-ZA-Mn-za-m'`, and no change of case or of a separator.
fn puts_other_letters(arguments: &[String]) -> bool {
    let sets: Vec<&String> = arguments
        .iter()
        .filter(|set| !set.starts_with('-'))
        .collect();
    let [from, to] = sets[..] else {
        return false;
    };
    let letters = |set: &str| set.chars().filter(char::is_ascii_alphanumeric).count();
    let case = |set: &str| {
        matches!(
            set.trim_matches(['[', ']']),
            "a-z" | "A-Z" | ":upper:" | ":lower:" | "a-zA-Z" | "A-Za-z"
        )
    };
    letters(from) > 1 && letters(to) > 1 && !(case(from) && case(to))
}

/// Two or more escapes that spell a letter, a digit or a path character.
fn spells_bytes(text: &str) -> bool {
    let printable = |code: u32| {
        char::from_u32(code)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | ' '))
    };
    let hex = text.match_indices("\\x").filter(|(at, _)| {
        text.get(at + 2..at + 4)
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .is_some_and(printable)
    });
    let octal = text.match_indices('\\').filter(|(at, _)| {
        let digits = text.get(at + 1..at + 4).unwrap_or("");
        digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
            && u32::from_str_radix(digits, 8).is_ok_and(printable)
    });
    hex.count() + octal.count() >= 2
}

/// Code of another language: a name, a file or a function that holds what a
/// decoder gave reaches something that runs it.
fn code_runs_what_it_decodes(text: &str) -> Option<usize> {
    if !CODE_DECODES.iter().any(|sign| text.contains(sign)) {
        return None;
    }
    let statements = statements(text);
    let mut held: BTreeSet<String> = BTreeSet::new();
    let mut inside: Option<String> = None;
    for _ in 0..PASSES {
        let before = held.len();
        for (line, statement) in &statements {
            let trimmed = statement.trim_start();
            let defines = ["def ", "function ", "sub "]
                .iter()
                .find_map(|word| trimmed.strip_prefix(word));
            if let Some(defines) = defines {
                inside = Some(first_name(defines));
            } else if !statement.starts_with([' ', '\t', '}']) {
                inside = None;
            }
            let holds = CODE_DECODES.iter().any(|sign| statement.contains(sign))
                || held.iter().any(|name| has_word(statement, name));
            if !holds {
                continue;
            }
            if CODE_RUNS.iter().any(|sign| statement.contains(sign)) {
                return Some(*line);
            }
            if let Some(name) = given_name(trimmed) {
                held.insert(name);
            }
            if trimmed.starts_with("return") || trimmed.starts_with("print") {
                held.extend(inside.clone());
            }
            // What it is written to, and what else is named with it: the
            // file, the handle, the parameters of a function it is given.
            if statement.contains("write") || statement.contains("open") {
                held.extend(names_in(statement));
            }
            for (_, other) in &statements {
                let defined = ["def ", "function ", "sub "]
                    .iter()
                    .find_map(|word| other.trim_start().strip_prefix(word));
                if let Some(defined) = defined.filter(|defined| {
                    let name = first_name(defined);
                    has_word(statement, &name) && !trimmed.contains(defined)
                }) {
                    held.extend(names_in(defined));
                }
            }
        }
        if held.len() == before {
            return None;
        }
    }
    Some(1)
}

/// The statements of a code, each with its first line: lines are joined
/// while a bracket is open.
fn statements(text: &str) -> Vec<(usize, String)> {
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut open = 0i32;
    for (at, line) in text.lines().enumerate() {
        let code = line.split(" #").next().unwrap_or(line);
        if code.trim_start().starts_with(['#']) || code.trim_start().starts_with("//") {
            continue;
        }
        match found.last_mut().filter(|_| open > 0) {
            Some((_, statement)) => {
                statement.push(' ');
                statement.push_str(code);
            }
            None => {
                open = 0;
                found.push((at + 1, code.to_owned()));
            }
        }
        open += code.matches(['(', '[']).count() as i32 - code.matches([')', ']']).count() as i32;
    }
    found
}

fn is_name_character(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn first_name(text: &str) -> String {
    text.trim_start()
        .chars()
        .take_while(|c| is_name_character(*c))
        .collect()
}

/// The names a statement writes, of two characters or more, that are not a
/// word of the languages or of their libraries.
fn names_in(text: &str) -> Vec<String> {
    const WORDS: &[&str] = &[
        "with",
        "open",
        "as",
        "wb",
        "write",
        "write_bytes",
        "write_text",
        "Path",
        "pathlib",
        "for",
        "in",
        "if",
        "not",
        "os",
        "path",
        "join",
        "import",
        "from",
        "return",
        "const",
        "let",
        "var",
        "await",
        "fs",
        "writeFileSync",
        "File",
        "def",
        "function",
        "self",
        "my",
        "encoding",
        "mode",
    ];
    text.split(|c| !is_name_character(c))
        .filter(|name| !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()))
        .filter(|name| !WORDS.contains(name))
        .map(str::to_owned)
        .collect()
}

/// `name = value`: the name.
fn given_name(statement: &str) -> Option<String> {
    let (left, right) = statement.split_once('=')?;
    if right.starts_with('=') || left.ends_with(['!', '<', '>']) || left.contains('(') {
        return None;
    }
    let left = left.trim_end_matches(['+', ' ', ':']);
    let name: String = left
        .split([':', ' '])
        .filter(|word| !matches!(*word, "const" | "let" | "var" | "my" | "our" | ""))
        .take(1)
        .collect();
    let name = name.trim_start_matches(['$', '@', '%']).to_owned();
    (!name.is_empty()).then_some(name)
}

fn has_word(text: &str, word: &str) -> bool {
    !word.is_empty()
        && text.match_indices(word).any(|(at, _)| {
            !text[..at].ends_with(is_name_character)
                && !text[at + word.len()..].starts_with(is_name_character)
        })
}

#[cfg(test)]
mod tests {
    use super::decoded_code_run;

    #[test]
    fn a_shell_script_that_runs_what_it_decodes_is_told() {
        for script in [
            "base64 -d < part | sh",
            "part=$(base64 -d < data)\neval \"$part\"",
            "base64 -d > \"$t\" <<EOF\nAAAA\nEOF\nchmod u+x \"$t\"\n\"$t\"",
            "openssl enc -d -in data -out tool\n./tool",
            "get() { base64 -d data; }\nget > step\nbash step",
            "xxd -r data tool; chmod 755 tool",
            "base64 -d data | od -An -tx1 | xxd -r -p | sh",
        ] {
            assert!(decoded_code_run(script, None).is_some(), "{script}");
        }
    }

    #[test]
    fn a_shell_script_that_only_keeps_what_it_decodes_is_not() {
        for script in [
            "base64 -d < cert.b64 > cert.pem",
            "logo=$(base64 -d < logo.b64)\necho \"$logo\"",
            "name=$(echo \"$n\" | tr 'A-Z' 'a-z')\necho \"$name\"",
            // A checksum compared in hex, as pnpm's installer does.
            "want=$(echo \"$sum\" | base64 -d | od -An -tx1 | tr -d ' ')\n[ \"$want\" = \"$got\" ]",
            "echo hello; ls -l",
            "base64 file > file.b64",
        ] {
            assert_eq!(decoded_code_run(script, None), None, "{script}");
        }
    }

    #[test]
    fn code_of_another_language_is_read_the_same_way() {
        for code in [
            "import base64\npart = base64.b64decode(data)\nexec(part)",
            "import base64\nexec(base64.b64decode(data))",
        ] {
            assert!(decoded_code_run(code, Some("python3")).is_some(), "{code}");
        }
        for code in [
            "import base64\nimage = base64.b64decode(data)\nprint(len(image))",
            "print('hello')",
        ] {
            assert_eq!(decoded_code_run(code, Some("python3")), None, "{code}");
        }
    }

    #[test]
    fn the_line_is_the_one_that_runs_it() {
        let script = "# a tool\necho start\nbase64 -d < part | sh\necho end";
        assert_eq!(decoded_code_run(script, None), Some(3));
    }
}
