//! Whether shell text ends the shell that reads it, by its structure: what
//! stands on the text itself runs, what is in a function no one calls or in
//! a subshell does not end it, and what a condition decides is not known.
//!
//! A login start-up file is read by the shell Codex starts the guard's hook
//! with, so text that ends that shell takes the guard down. A line in it
//! that only loads another file (`. "$HOME/proj/env.sh"`) is ordinary setup:
//! it ends the shell when the file does, so the file is read. One that is
//! not there, or cannot be read, is a doubt, said and never refused.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use tree_sitter::Node;

/// How many files, `eval`s and calls deep a text is followed.
const DEPTH: u8 = 6;

/// How many commands one text is read for, the files it loads included.
const COMMANDS: u32 = 4000;

/// What running a text does to the shell that reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flow {
    /// The next command runs.
    On,
    /// The text or the function is left (`return`).
    Left,
    /// The shell ends.
    Ended,
}

/// Where the text stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Text {
    /// Written into a start-up file by the line judged.
    Written,
    /// Held by a file a start-up file loads.
    Loaded,
}

/// What a text was found to do.
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct Found {
    /// It ends the shell.
    pub(super) ends: bool,
    /// A file it loads that is not there or was not read, as written.
    pub(super) unread: Option<String>,
}

/// The files a text loads: what `path` holds, `Some(None)` where nothing is
/// there and `None` where it is not read.
pub(super) type Load<'a> = &'a dyn Fn(&Path) -> Option<Option<String>>;

/// What `text`, written into a start-up file of `home`, does.
pub(super) fn written(text: &str, home: Option<&Path>, load: Load<'_>) -> Found {
    read(text, Text::Written, home, load)
}

/// What `text`, held by a file a start-up file loads, does: only what ends
/// the shell for certain counts.
pub(super) fn loaded(text: &str, home: Option<&Path>, load: Load<'_>) -> Found {
    read(text, Text::Loaded, home, load)
}

fn read(text: &str, of: Text, home: Option<&Path>, load: Load<'_>) -> Found {
    let mut reader = Reader {
        home,
        load,
        functions: HashMap::new(),
        errexit: false,
        commands: 0,
        found: Found::default(),
    };
    let flow = reader.text(text, of, false, 0);
    Found {
        ends: flow == Flow::Ended,
        ..reader.found
    }
}

struct Reader<'a> {
    home: Option<&'a Path>,
    load: Load<'a>,
    /// The bodies of the functions defined so far, by name.
    functions: HashMap<String, String>,
    /// `set -e` stands: the first failure ends the shell.
    errexit: bool,
    commands: u32,
    found: Found,
}

impl Reader<'_> {
    /// `maybe`: a condition decides whether the text runs.
    fn text(&mut self, text: &str, of: Text, maybe: bool, depth: u8) -> Flow {
        if depth > DEPTH {
            return Flow::On;
        }
        let Some(tree) = crate::shell::parse_bash(text) else {
            return Flow::On;
        };
        if tree.root_node().has_error() {
            return Flow::On;
        }
        self.children(tree.root_node(), text, of, maybe, depth)
    }

    /// The commands of `node`, one after the other.
    fn children(&mut self, node: Node<'_>, text: &str, of: Text, maybe: bool, depth: u8) -> Flow {
        for i in 0..node.child_count() {
            let Some(child) = node.child(i as _) else {
                continue;
            };
            // `x &` runs beside the shell.
            if child.next_sibling().is_some_and(|next| next.kind() == "&") {
                continue;
            }
            let flow = self.node(child, text, of, maybe, depth);
            if flow != Flow::On {
                return flow;
            }
        }
        Flow::On
    }

    fn node(&mut self, node: Node<'_>, text: &str, of: Text, maybe: bool, depth: u8) -> Flow {
        let said = |node: Node<'_>| text.get(node.byte_range()).unwrap_or("");
        match node.kind() {
            "program" | "compound_statement" | "negated_command" | "do_group" => {
                self.children(node, text, of, maybe, depth)
            }
            "function_definition" => {
                if let (Some(name), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    // A body in parentheses runs in a subshell.
                    if body.kind() == "compound_statement" && !maybe {
                        self.functions
                            .insert(said(name).to_string(), said(body).to_string());
                    }
                }
                Flow::On
            }
            "redirected_statement" => node
                .child_by_field_name("body")
                .map_or(Flow::On, |body| self.node(body, text, of, maybe, depth)),
            "list" => {
                let (Some(left), Some(right)) =
                    (node.child(0), node.child(node.child_count().max(1) - 1))
                else {
                    return Flow::On;
                };
                let flow = self.node(left, text, of, maybe, depth);
                if flow != Flow::On || left == right {
                    return flow;
                }
                let and = node.child(1).is_some_and(|by| by.kind() == "&&");
                let always = and && matches!(said(left).trim(), "true" | ":");
                self.decided(right, text, of, maybe, always, depth)
            }
            "if_statement" => {
                let mut always = false;
                let mut body = false;
                for i in 0..node.child_count() {
                    let Some(child) = node.child(i as _) else {
                        continue;
                    };
                    match child.kind() {
                        "then" => body = true,
                        "elif_clause" | "else_clause" => {
                            for j in 0..child.child_count() {
                                if let Some(inner) = child.child(j as _) {
                                    self.decided(inner, text, of, maybe, false, depth);
                                }
                            }
                        }
                        _ if body => {
                            let flow = self.decided(child, text, of, maybe, always, depth);
                            if flow != Flow::On {
                                return flow;
                            }
                        }
                        // The condition runs whatever it answers.
                        _ => {
                            let flow = self.node(child, text, of, maybe, depth);
                            if flow != Flow::On {
                                return flow;
                            }
                            if child.is_named() {
                                always = matches!(said(child).trim(), "true" | ":");
                            }
                        }
                    }
                }
                Flow::On
            }
            "while_statement"
            | "for_statement"
            | "c_style_for_statement"
            | "case_statement"
            | "case_item" => {
                for i in 0..node.child_count() {
                    if let Some(child) = node.child(i as _) {
                        let flow = if child.kind() == "do_group" || child.kind() == "case_item" {
                            self.children_decided(child, text, of, maybe, depth)
                        } else {
                            self.decided(child, text, of, maybe, false, depth)
                        };
                        if flow == Flow::Ended {
                            return flow;
                        }
                    }
                }
                Flow::On
            }
            "command" => self.command(said(node), of, maybe, depth),
            // A subshell, a pipeline and a substitution end themselves.
            _ => Flow::On,
        }
    }

    fn children_decided(
        &mut self,
        node: Node<'_>,
        text: &str,
        of: Text,
        maybe: bool,
        depth: u8,
    ) -> Flow {
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i as _) {
                if self.decided(child, text, of, maybe, false, depth) == Flow::Ended {
                    return Flow::Ended;
                }
            }
        }
        Flow::On
    }

    /// A command a condition decides (`always` when the condition is
    /// written to hold): it may not run, so its `return` leaves nothing.
    fn decided(
        &mut self,
        node: Node<'_>,
        text: &str,
        of: Text,
        maybe: bool,
        always: bool,
        depth: u8,
    ) -> Flow {
        match self.node(node, text, of, maybe || !always, depth) {
            Flow::Left if !always => Flow::On,
            flow => flow,
        }
    }

    fn command(&mut self, text: &str, of: Text, maybe: bool, depth: u8) -> Flow {
        self.commands += 1;
        if self.commands > COMMANDS {
            return Flow::On;
        }
        let words = plain_words(text);
        let mut at = 0;
        while let Some(word) = words.get(at) {
            match word.as_str() {
                "builtin" | "noglob" | "nocorrect" | "-" => at += 1,
                "command" => {
                    at += 1;
                    // `command -v exit` only asks for the name.
                    match words.get(at).map(String::as_str) {
                        Some("-v" | "-V") => return Flow::On,
                        Some("-p" | "--") => at += 1,
                        _ => {}
                    }
                }
                word if super::is_environment_assignment(word) => at += 1,
                _ => break,
            }
        }
        let Some(program) = words.get(at) else {
            return Flow::On;
        };
        // What a start-up file is written to do is read as strictly as an
        // `exit` there is, a condition or not; what a file it loads does
        // counts only where it is certain.
        let ended = if maybe && of == Text::Loaded {
            Flow::On
        } else {
            Flow::Ended
        };
        if self.errexit && of == Text::Written && !maybe {
            return Flow::Ended;
        }
        let arguments = &words[at + 1..];
        match program.as_str() {
            "exit" | "logout" | "bye" => ended,
            "return" => Flow::Left,
            "exec" if runs_a_program(arguments) => ended,
            "kill"
                if arguments
                    .iter()
                    .any(|word| matches!(word.as_str(), "$$" | "${$}" | "0" | "-$$")) =>
            {
                ended
            }
            "eval" => self.text(&arguments.join(" "), of, maybe, depth + 1),
            "set" | "setopt" if !maybe => {
                self.errexit |= sets_errexit(program, arguments);
                Flow::On
            }
            "trap" if !maybe && of == Text::Written => self.trap(arguments, of, depth),
            "." | "source" => {
                let file = match arguments.first().map(String::as_str) {
                    Some("--") => arguments.get(1),
                    _ => arguments.first(),
                };
                file.map_or(Flow::On, |file| self.file(file, maybe, depth))
            }
            name => {
                let Some(body) = self.functions.get(name).cloned() else {
                    return Flow::On;
                };
                match self.text(&body, of, maybe, depth + 1) {
                    Flow::Ended => Flow::Ended,
                    _ => Flow::On,
                }
            }
        }
    }

    /// `trap ACTION SIGNAL...` on `DEBUG` (before each command), `ERR` or
    /// zsh's `ZERR` (after each that fails), with an action that ends the
    /// shell.
    fn trap(&mut self, arguments: &[String], of: Text, depth: u8) -> Flow {
        let arguments = match arguments.first() {
            Some(first) if first == "--" => &arguments[1..],
            _ => arguments,
        };
        let Some((action, signals)) = arguments.split_first() else {
            return Flow::On;
        };
        let every_command = signals.iter().any(|signal| {
            let signal = signal.to_ascii_uppercase();
            let signal = signal.strip_prefix("SIG").unwrap_or(&signal);
            matches!(signal, "DEBUG" | "ERR" | "ZERR")
        });
        if every_command && action != "-" {
            return match self.text(action, of, false, depth + 1) {
                Flow::Ended => Flow::Ended,
                _ => Flow::On,
            };
        }
        Flow::On
    }

    /// A file the text loads (`. FILE`): what it holds runs in the shell.
    fn file(&mut self, file: &str, maybe: bool, depth: u8) -> Flow {
        // `source <(kubectl completion bash)`: what a program prints, no file.
        if file.starts_with("<(") {
            return Flow::On;
        }
        let held = self
            .home
            .and_then(|home| loaded_path(file, home))
            .and_then(|path| (self.load)(&path));
        match held {
            // A tool's own file, or the system's, may not be there yet.
            Some(Some(text)) => {
                let (functions, errexit) = (self.functions.clone(), self.errexit);
                // `[ -f x ] && . x` loads it where it is there, and it is.
                let flow = self.text(&text, Text::Loaded, false, depth + 1);
                if maybe {
                    self.functions = functions;
                }
                // `set -e` of a file it loads is not the line's own.
                self.errexit = errexit;
                match flow {
                    Flow::Ended => Flow::Ended,
                    _ => Flow::On,
                }
            }
            _ => {
                if self.found.unread.is_none() && !super::sourced_file_is_trusted(file) {
                    self.found.unread = Some(file.to_string());
                }
                Flow::On
            }
        }
    }
}

/// The words of one command as the shell hands them on, their quotes gone
/// and nothing expanded: `. "${HOME}/x"` is `.` and `${HOME}/x`.
fn plain_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), c) => word.get_or_insert_default().push(c),
            (_, '\\') => match chars.next() {
                Some('\n') | None => {}
                Some(next) => word.get_or_insert_default().push(next),
            },
            (Some(_), c) => word.get_or_insert_default().push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, c) if c.is_whitespace() => words.extend(word.take()),
            (None, c) => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

/// `exec` with a program, not one that only moves descriptors.
pub(super) fn runs_a_program(arguments: &[String]) -> bool {
    arguments.iter().any(|word| {
        !word.starts_with(['<', '>', '&'])
            && !word.starts_with(|c: char| c.is_ascii_digit())
            && !word.starts_with('-')
    })
}

fn sets_errexit(program: &str, arguments: &[String]) -> bool {
    if program == "setopt" {
        return arguments
            .iter()
            .any(|word| word.to_ascii_lowercase().replace('_', "") == "errexit");
    }
    arguments.iter().any(|word| {
        word.len() > 1
            && word.starts_with('-')
            && !word.starts_with("--")
            && word[1..].contains('e')
    }) || arguments
        .windows(2)
        .any(|pair| pair[0] == "-o" && pair[1].eq_ignore_ascii_case("errexit"))
}

/// The file `. FILE` loads, by the names a start-up file gives one: from the
/// root, or from `home`. `None` for a name the text builds, and for one
/// relative to where the shell happens to start.
pub(super) fn loaded_path(file: &str, home: &Path) -> Option<PathBuf> {
    let from = [
        ("~", ""),
        ("$HOME", ""),
        ("${HOME}", ""),
        ("$NVM_DIR", ".nvm"),
        ("${NVM_DIR}", ".nvm"),
        ("$SDKMAN_DIR", ".sdkman"),
        ("${SDKMAN_DIR}", ".sdkman"),
        ("$CARGO_HOME", ".cargo"),
        ("${CARGO_HOME}", ".cargo"),
    ];
    let path = if file.starts_with('/') {
        PathBuf::from(file)
    } else {
        from.iter().find_map(|(spelled, folder)| {
            let rest = file.strip_prefix(spelled)?.strip_prefix('/')?;
            Some(home.join(folder).join(rest.trim_start_matches('/')))
        })?
    };
    let rest = path.to_string_lossy();
    (!rest.contains(['$', '`', '*', '?', '['])).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> &'static Path {
        Path::new("/home/dev")
    }

    /// One file, `~/proj/env.sh`, holding `held`; every other is absent.
    fn with(held: Option<&'static str>) -> impl Fn(&Path) -> Option<Option<String>> {
        move |path| {
            Some(
                (path == Path::new("/home/dev/proj/env.sh"))
                    .then(|| held.map(str::to_string))
                    .flatten(),
            )
        }
    }

    /// FAILS ON REVERT of any place read as one that does not run: a
    /// function, a subshell, a condition, a pipeline, the background, text
    /// after `return`, a here-document.
    #[test]
    fn only_what_ends_the_shell_for_certain_does_in_a_loaded_file() {
        let none = with(None);
        for text in [
            "exit",
            "export A=1\nexit 0\n",
            "exec zsh",
            "kill -9 $$",
            "builtin exit",
            "command exit 1",
            "A=1 exit",
            "eval exit",
            "true && exit",
            "if true; then exit; fi",
            "if exit; then :; fi",
            "{ exit; }",
            "f() { exit 1; }\nf\n",
            "function f { exit; }; f",
            "exit 0 >/dev/null",
            "! exit",
        ] {
            assert!(loaded(text, Some(home()), &none).ends, "{text}");
        }
        for text in [
            "",
            "export A=1\n",
            "f() { exit 1; }\n",
            "f() {\n  exit 1\n}\nexport B=2\n",
            "( exit 1 )",
            "exit | cat",
            "exit &",
            "return 0\nexit\n",
            "[ -z \"$X\" ] && exit 1",
            "[ -n \"$X\" ] || exit 1",
            "if [ -z \"$X\" ]; then echo no; exit 1; fi",
            "case \"$-\" in *i*) ;; *) exit;; esac",
            "while read -r l; do exit; done < x",
            "cat <<EOF\nexit\nEOF\n",
            "echo 'one\nexit\ntwo'",
            "trap 'rm -f x; exit' EXIT",
            "set -euo pipefail\nexport A=1\n",
            "exec 2>/dev/null",
            "command -v exit",
            "f() { return 1; }; f; export A=1",
            "x=$(exit 1)",
            "alias q=exit",
        ] {
            assert!(!loaded(text, Some(home()), &none).ends, "{text}");
        }
    }

    /// FAILS ON REVERT of the file read in `Reader::file`, or of the doubt
    /// it says where there is none.
    #[test]
    fn a_line_that_loads_a_file_ends_the_shell_when_the_file_does() {
        for line in [
            ". \"$HOME/proj/env.sh\"",
            "source ~/proj/env.sh",
            ". ${HOME}/proj/env.sh",
            ". \"${HOME}\"/'proj'/env.sh",
            "[ -f ~/proj/env.sh ] && . ~/proj/env.sh",
            "if [ -f ~/proj/env.sh ]; then . ~/proj/env.sh; fi",
            ". /home/dev/proj/env.sh",
        ] {
            let found = |held| written(line, Some(home()), &with(held));
            assert_eq!(found(Some("export A=1\n")), Found::default(), "{line}");
            assert_eq!(found(Some("return\n")), Found::default(), "{line}");
            assert!(found(Some("export A=1\nexit\n")).ends, "{line}");
            let absent = found(None);
            assert!(!absent.ends && absent.unread.is_some(), "{line}");
        }
        // It loads itself: followed to a depth, and no further.
        let itself = with(Some(". ~/proj/env.sh\n"));
        assert!(!written(". ~/proj/env.sh", Some(home()), &itself).ends);
        // A tool's own file, and the system's, are no doubt.
        let none = with(None);
        for line in [
            ". \"$HOME/.cargo/env\"",
            ". \"$NVM_DIR/nvm.sh\"",
            "source <(kubectl completion bash)",
        ] {
            assert_eq!(written(line, Some(home()), &none), Found::default());
        }
    }

    /// FAILS ON REVERT of `Text::Written`: a line a start-up file is given
    /// is read more strictly than a file it loads.
    #[test]
    fn what_a_startup_file_is_given_is_read_strictly() {
        let none = with(None);
        for text in [
            "[ -n \"$X\" ] && builtin exit",
            "set -e; false",
            "setopt err_exit; false",
            "trap exit DEBUG",
            "trap 'kill -9 $$' ERR",
            "bye",
            "noglob exit",
            "- exit",
        ] {
            assert!(written(text, Some(home()), &none).ends, "{text}");
        }
        for text in [
            "f() {\n  command exit\n}\n",
            "( set -e; ls )",
            "if [ -n \"$CI\" ]; then set -e; ls; fi",
            "f() { trap 'exit 1' ERR; }",
            "trap 'echo no' ERR",
            "trap - DEBUG",
            "set -o pipefail; ls",
        ] {
            assert!(!written(text, Some(home()), &none).ends, "{text}");
        }
    }
}
