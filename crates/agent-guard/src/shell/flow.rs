//! Where the text of a line goes: what reaches a sink, for the checks new in
//! 1.6.19.
//!
//! A line holds text that runs and text that is only data. The projection
//! ([`super::project`]) masks the data it can tell by a name (`echo`
//! prints, `cat` only reads) and keeps in view whatever may still run. A
//! line in doubt (a function of its own, an interpreter beside a file it
//! writes, a script sourced, the search path changed) keeps more in view:
//! the text a function is handed, the body of a here-document a program of
//! the line may run. The checks of 1.6.18 read that doubt as before. The
//! checks added since read a line through this resolver instead: one place
//! decides, for each piece the masks would hide or the doubt keeps in view,
//! whether it reaches a sink.
//!
//! The pieces:
//!
//! - an argument of a call to a function the line defines: data where the
//!   function only prints or serializes what it is handed (`printf`,
//!   `echo`, `jq`, code that prints JSON) and what the call prints runs
//!   nowhere; any other body (`eval`, a shell's `-c`, `ssh`, `source`, an
//!   interpreter's code, the argument run as the command, any other
//!   program) hands it to a sink;
//! - the text a line writes into a file (a here-document `cat` or `tee`
//!   writes, what `echo` or `printf` print into it): data where no step of
//!   the line runs that file ([`line_runs_file`]): handed to a shell or an
//!   interpreter, run by its path, sourced, loaded and run by code
//!   (`exec(open(F).read())`, `runpy`, an import), copied, made executable,
//!   or a place that runs on its own. A file only read (`json.load`,
//!   `read()`, `cat`, `wc`, `jq`) is data;
//! - the strings of inline code that opens and runs nothing
//!   ([`super::written_code_literals_blanked`]).
//!
//! What the resolver cannot decide (the search path changed, a name
//! rebound, a script sourced or run that the guard does not read) puts
//! nothing back in view: the checks new in 1.6.19 read the line as the
//! masks read it with no doubt, so what only the doubt shows never refuses
//! more than 1.6.18 did. A piece that reaches a sink is read even where the
//! masks hide it (`echo(){ eval "$*"; }; echo "..."`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

use super::{
    body_hands_arguments_to_printers_only, call_output_may_run, code_runner_of_written,
    collect_all_commands, collect_nodes_of_kind, command_name, heredoc_writes, inline_calls,
    inline_code_pieces, names_no_file, node_contains_kind, node_text, normalized_command_name,
    output_redirect_targets, parse_line, shell_word, within, written_code_literals_blanked,
    PRINTS_ITS_ARGUMENTS,
};

/// What the resolver found of a line ([`resolve`]).
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct FlowReading {
    /// The line read.
    line: String,
    /// Each piece of the line that reaches no sink, as the line holds it.
    data: Vec<String>,
    /// Of [`Self::data`], the pieces a line writes into a file no step
    /// runs, or hands a function that only prints: the text the guard's own
    /// checks take for data too ([`held_blank_written`]).
    written: Vec<String>,
    /// Each piece of the line that reaches a sink, as the line holds it:
    /// read even where the masks hide it.
    sinks: Vec<String>,
    /// The arguments a function of the line runs as a line (`eval "$1"`,
    /// `sh -c "$*"`, `source`), and those it hands `ssh` (`true`): read as
    /// lines of their own ([`Self::lines_run`]).
    runs_lines: Vec<(String, bool)>,
}

/// The shortest piece the resolver takes out: shorter text names nothing a
/// check reads.
const SHORTEST_PIECE: usize = 3;

impl FlowReading {
    /// Whether every occurrence of `piece` on the line is a piece of data:
    /// only then is it taken out of a text read from the line.
    fn only_data(&self, piece: &str) -> bool {
        let entries = self.data.iter().filter(|data| *data == piece).count();
        entries > 0 && self.line.matches(piece).count() == entries
    }

    /// `text` (the line, or a reading of it such as its projection) as the
    /// checks new in 1.6.19 read it: each piece of data blanked (each byte a
    /// space, line ends kept) where every occurrence of it on the line is
    /// data, and each piece that reaches a sink after it, on a line of its
    /// own.
    pub(crate) fn read<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let blanked = self.blank(text);
        if self.sinks.is_empty() {
            return blanked;
        }
        let mut joined = blanked.into_owned();
        for sink in &self.sinks {
            joined.push('\n');
            joined.push_str(sink);
        }
        Cow::Owned(joined)
    }

    /// `text` with each piece of data blanked, as [`Self::read`] does, and
    /// nothing added: what a check of 1.6.18 reads, which may only lose
    /// text the line holds as data.
    pub(crate) fn blank<'a>(&self, text: &'a str) -> Cow<'a, str> {
        self.blank_of(&self.data, text)
    }

    /// `text` with the pieces of `pieces` that are data blanked.
    fn blank_of<'a>(&self, pieces: &[String], text: &'a str) -> Cow<'a, str> {
        let mut out: Option<String> = None;
        let mut seen: Vec<&str> = Vec::new();
        for piece in pieces {
            if seen.contains(&piece.as_str()) || !self.only_data(piece) {
                continue;
            }
            seen.push(piece);
            let current = out.as_deref().unwrap_or(text);
            if !current.contains(piece.as_str()) {
                continue;
            }
            let blank: String = piece
                .bytes()
                .map(|b| {
                    if b == b'\n' || b == b'\r' {
                        b as char
                    } else {
                        ' '
                    }
                })
                .collect();
            out = Some(current.replace(piece.as_str(), &blank));
        }
        match out {
            Some(text) => Cow::Owned(text),
            None => Cow::Borrowed(text),
        }
    }

    /// The lines functions of the line run: here (`false`), or on another
    /// host through `ssh` (`true`).
    pub(crate) fn lines_run(&self, remote: bool) -> Vec<String> {
        self.runs_lines
            .iter()
            .filter(|(_, on_another_host)| *on_another_host == remote)
            .map(|(line, _)| line.clone())
            .collect()
    }

    /// Whether `piece` of the line (a command, a word) stands somewhere on
    /// it outside the pieces of data: a piece the line does not hold as
    /// written is taken to.
    pub(crate) fn shows(&self, piece: &str) -> bool {
        let piece = piece.trim();
        if piece.is_empty() {
            return true;
        }
        let regions = self.data_regions();
        let mut found = false;
        for (at, _) in self.line.match_indices(piece) {
            found = true;
            if !regions.iter().any(|region| region.contains(&at)) {
                return true;
            }
        }
        !found
    }

    /// Where the pieces of data stand on the line, in bytes.
    fn data_regions(&self) -> Vec<std::ops::Range<usize>> {
        let mut regions = Vec::new();
        for piece in self.data.iter().filter(|piece| self.only_data(piece)) {
            for (at, _) in self.line.match_indices(piece.as_str()) {
                regions.push(at..at + piece.len());
            }
        }
        regions
    }
}

/// How many readings [`resolve`] keeps: an analysis reads its line, the
/// lines it holds and their projections.
const KEPT: usize = 8;

thread_local! {
    static RESOLVED: RefCell<Vec<(String, Rc<FlowReading>)>> = const { RefCell::new(Vec::new()) };
    static HELD: RefCell<Vec<Rc<Lazy>>> = const { RefCell::new(Vec::new()) };
}

/// What reaches a sink on `line` ([`FlowReading`]), kept for the lines read
/// last so an analysis reads its line once.
pub(crate) fn resolve(line: &str) -> Rc<FlowReading> {
    if let Some(found) = RESOLVED.with(|kept| {
        kept.borrow()
            .iter()
            .find(|(text, _)| text == line)
            .map(|(_, reading)| Rc::clone(reading))
    }) {
        return found;
    }
    let reading = Rc::new(resolve_now(line));
    RESOLVED.with(|kept| {
        let mut kept = kept.borrow_mut();
        if kept.len() >= KEPT {
            kept.remove(0);
        }
        kept.push((line.to_owned(), Rc::clone(&reading)));
    });
    reading
}

/// A line held, read on the first check that asks ([`resolve`]).
struct Lazy {
    line: String,
    reading: std::cell::OnceCell<Rc<FlowReading>>,
}

impl Lazy {
    fn get(&self) -> Rc<FlowReading> {
        Rc::clone(self.reading.get_or_init(|| resolve(&self.line)))
    }
}

/// The reading of the line an analysis is reading, held while the
/// returned guard lives: the checks new in 1.6.19 deep in the engine read
/// through it ([`held_read`], [`held_shows`]). The line is read on the first
/// check that asks.
pub(crate) struct Held {
    _private: (),
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.with(|held| {
            held.borrow_mut().pop();
        });
    }
}

/// Hold the line an analysis reads for the checks read inside it. A long
/// line is read at once, while its tree is still kept: a long line is
/// parsed once in an analysis.
pub(crate) fn hold(line: &str) -> Held {
    let lazy = Rc::new(Lazy {
        line: line.to_owned(),
        reading: std::cell::OnceCell::new(),
    });
    if line.len() >= super::PARSE_CACHE_FROM {
        lazy.get();
    }
    HELD.with(|held| held.borrow_mut().push(lazy));
    Held { _private: () }
}

/// The reading of the line held, where one is.
fn held() -> Option<Rc<FlowReading>> {
    HELD.with(|held| held.borrow().last().cloned())
        .map(|lazy| lazy.get())
}

/// `text` as the checks new in 1.6.19 read it ([`FlowReading::read`]) in
/// the analysis of the line held; as it is where none is held.
pub(crate) fn held_read(text: &str) -> Cow<'_, str> {
    match held() {
        Some(reading) => match reading.read(text) {
            Cow::Borrowed(_) => Cow::Borrowed(text),
            Cow::Owned(owned) => Cow::Owned(owned),
        },
        None => Cow::Borrowed(text),
    }
}

/// `text` with only the data of the line held blanked
/// ([`FlowReading::blank`]): for a check of 1.6.18 the resolver narrows.
pub(crate) fn held_blank(text: &str) -> Cow<'_, str> {
    match held() {
        Some(reading) => match reading.blank(text) {
            Cow::Borrowed(_) => Cow::Borrowed(text),
            Cow::Owned(owned) => Cow::Owned(owned),
        },
        None => Cow::Borrowed(text),
    }
}

/// `text` with only what the line held writes into a file no step runs,
/// or hands a function that only prints, blanked: what the guard's own
/// checks take for data. Text in code, or what a line prints to the
/// terminal, stays theirs to read.
pub(crate) fn held_blank_written(text: &str) -> Cow<'_, str> {
    match held() {
        Some(reading) => match reading.blank_of(&reading.written, text) {
            Cow::Borrowed(_) => Cow::Borrowed(text),
            Cow::Owned(owned) => Cow::Owned(owned),
        },
        None => Cow::Borrowed(text),
    }
}

/// Whether `piece` stands outside the data of the line held
/// ([`FlowReading::shows`]); true where none is held.
pub(crate) fn held_shows(piece: &str) -> bool {
    held().is_none_or(|reading| reading.shows(piece))
}

/// Whether a line may hold a piece the resolver reads: a function, a file
/// written, inline code.
fn may_hold_pieces(line: &str) -> bool {
    line.contains("()")
        || line.contains("function ")
        || line.contains('>')
        || line.contains("<<")
        || line.contains(" -c")
        || line.contains(" -e")
}

fn resolve_now(line: &str) -> FlowReading {
    let mut reading = FlowReading {
        line: line.to_owned(),
        ..FlowReading::default()
    };
    if !may_hold_pieces(line) {
        return reading;
    }
    let Some((tree, _doubt)) = parse_line(line) else {
        return reading;
    };
    let root = tree.root_node();
    let bytes = line.as_bytes();
    function_arguments(root, bytes, &mut reading);
    // Whether a step runs a file is asked of the line with what its
    // functions only print taken out: `mk "bash persist.sh"` runs nothing.
    let functions_read = reading.read(line).into_owned();
    written_text(root, line, &functions_read, &mut reading);
    code_strings(line, &mut reading);
    held_lines(line, &mut reading);
    reading
        .data
        .retain(|piece| piece.trim().len() >= SHORTEST_PIECE);
    reading
        .written
        .retain(|piece| piece.trim().len() >= SHORTEST_PIECE);
    reading
}

/// The data of the lines the line hands a program that runs one (`ssh h
/// '...'`, `bash -c "..."`, `eval`), each read as a line of its own. A
/// piece the outer quoting splits (`'"'"'`) is taken in the parts between
/// the quotes, as the line holds them.
fn held_lines(line: &str, reading: &mut FlowReading) {
    const RUN_LINES: &[&str] = &[
        "ssh", "sh", "bash", "zsh", "dash", "ksh", "ash", "eval", "su", "sudo",
    ];
    let read = crate::shell_words::read_line(line);
    for command in &read.commands {
        let words: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
        let Some(at) = crate::threats::effective_command_index(&words) else {
            continue;
        };
        let name = crate::threats::token_basename(&words[at]).to_ascii_lowercase();
        if !RUN_LINES.contains(&name.as_str()) {
            continue;
        }
        for word in &words[at + 1..] {
            if word.len() >= line.len() || !word.contains(char::is_whitespace) {
                continue;
            }
            // A file the inner line writes that the line runs keeps its text.
            let runs_its_files = crate::shell_words::read_line(word)
                .commands
                .iter()
                .flat_map(|inner| inner.writes.iter())
                .any(|target| runs_file_in(&functions_resolved(line), line, &target.text));
            if runs_its_files {
                continue;
            }
            let inner = resolve(word);
            // What the resolver finds data in the inner line.
            let pieces: Vec<String> = inner
                .data
                .iter()
                .filter(|piece| inner.only_data(piece))
                .cloned()
                .collect();
            for piece in pieces {
                if line.contains(piece.as_str()) {
                    reading.data.push(piece);
                } else {
                    reading.data.extend(
                        piece
                            .split('\'')
                            .map(str::trim)
                            .filter(|part| part.len() >= SHORTEST_PIECE)
                            .map(str::to_owned),
                    );
                }
            }
        }
    }
}

/// The line with only the arguments of its functions resolved
/// ([`function_arguments`]): what [`line_runs_file`] reads.
fn functions_resolved(line: &str) -> String {
    if !line.contains("()") && !line.contains("function ") {
        return line.to_owned();
    }
    let Some((tree, _doubt)) = parse_line(line) else {
        return line.to_owned();
    };
    let mut reading = FlowReading {
        line: line.to_owned(),
        ..FlowReading::default()
    };
    function_arguments(tree.root_node(), line.as_bytes(), &mut reading);
    reading
        .data
        .retain(|piece| piece.trim().len() >= SHORTEST_PIECE);
    reading.read(line).into_owned()
}

/// The arguments of the calls of each function the line defines: data
/// where the function only prints or serializes them and what the call
/// prints runs nowhere, a sink otherwise.
fn function_arguments(root: tree_sitter::Node<'_>, bytes: &[u8], reading: &mut FlowReading) {
    let mut definitions = Vec::new();
    collect_nodes_of_kind(root, "function_definition", &mut definitions, 0);
    if definitions.is_empty() {
        return;
    }
    let mut commands = Vec::new();
    collect_all_commands(root, &mut commands, 0);
    let named: Vec<(String, tree_sitter::Node<'_>)> = definitions
        .iter()
        .filter_map(|definition| {
            let name = definition.child_by_field_name("name")?;
            Some((node_text(name, bytes), *definition))
        })
        .collect();
    // A function that only prints, by its own body. One defined twice with
    // another body, or whose body hands an argument to anything else, is a
    // sink.
    // A body that hands an argument to a function of the line that only
    // prints only prints too: read until nothing changes.
    let mut printers: Vec<String> = Vec::new();
    let mut prints: Vec<(String, bool)> = Vec::new();
    for _ in 0..4 {
        prints = named
            .iter()
            .map(|(name, definition)| {
                let text = node_text(*definition, bytes);
                let once = named
                    .iter()
                    .filter(|(other, _)| other == name)
                    .all(|(_, other)| node_text(*other, bytes) == text);
                let only_prints = once
                    && definition.child_by_field_name("body").is_some_and(|body| {
                        body_hands_arguments_to_printers_only(body, bytes, &printers)
                    });
                (name.clone(), only_prints)
            })
            .collect();
        let now: Vec<String> = prints
            .iter()
            .filter(|(_, only_prints)| *only_prints)
            .map(|(name, _)| name.clone())
            .collect();
        if now == printers {
            break;
        }
        printers = now;
    }
    // A function named as a printer or an interpreter that is a sink makes
    // every body that calls that name a sink too.
    let rebound_sinks: Vec<String> = prints
        .iter()
        .filter(|(name, only_prints)| {
            let name = normalized_command_name(name);
            !only_prints
                && (PRINTS_ITS_ARGUMENTS.contains(&name.as_str())
                    || name.starts_with("python")
                    || name.starts_with("node"))
        })
        .map(|(name, _)| name.clone())
        .collect();
    if !rebound_sinks.is_empty() {
        for (name, only_prints) in &mut prints {
            let Some((_, definition)) = named.iter().find(|(other, _)| other == name) else {
                continue;
            };
            let mut inner = Vec::new();
            collect_all_commands(*definition, &mut inner, 0);
            if inner.iter().any(|command| {
                command_name(*command, bytes).is_some_and(|called| rebound_sinks.contains(&called))
            }) {
                *only_prints = false;
            }
        }
    }
    for call in &commands {
        let Some(name) = command_name(*call, bytes) else {
            continue;
        };
        let Some((_, only_prints)) = prints.iter().find(|(defined, _)| *defined == name) else {
            continue;
        };
        if named
            .iter()
            .any(|(other, definition)| *other == name && within(*call, *definition))
        {
            continue;
        }
        // What the call prints into a file a step of the line runs runs.
        let printed_into_a_run = call
            .parent()
            .filter(|parent| parent.kind() == "redirected_statement")
            .is_some_and(|statement| {
                output_redirect_targets(statement, bytes)
                    .iter()
                    .filter(|target| !names_no_file(target))
                    .any(|target| runs_file_in(&reading.line, &reading.line, target))
            });
        let data = *only_prints && !call_output_may_run(*call, bytes) && !printed_into_a_run;
        let runs = named
            .iter()
            .find(|(defined, _)| *defined == name)
            .map(|(_, definition)| body_runs_its_arguments(*definition, bytes))
            .unwrap_or_default();
        let mut cursor = call.walk();
        for argument in call.children_by_field_name("argument", &mut cursor) {
            // A substitution in an argument runs, whatever the function
            // does with what it prints.
            if node_contains_kind(argument, "command_substitution", 0)
                || node_contains_kind(argument, "process_substitution", 0)
            {
                continue;
            }
            let text = node_text(argument, bytes);
            if data {
                reading.written.push(text.clone());
                reading.data.push(text);
            } else {
                let word = shell_word(&text);
                if let Some(remote) = runs {
                    reading.runs_lines.push((word.clone(), remote));
                }
                reading.sinks.push(word);
            }
        }
    }
}

/// How a function's body runs an argument as a line: `Some(false)` here
/// (`eval`, `source`, `.`, a shell's `-c`, `su -c`), `Some(true)` through
/// `ssh`, `None` when it runs none as a line.
fn body_runs_its_arguments(definition: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<bool> {
    let mut commands = Vec::new();
    collect_all_commands(definition, &mut commands, 0);
    let positional = |text: &str| {
        text.contains("$1")
            || text.contains("${1}")
            || text.contains("$@")
            || text.contains("$*")
            || text.contains("${@}")
            || text.contains("${*}")
    };
    let mut found = None;
    for command in commands {
        let name = command_name(command, bytes)
            .map(|name| normalized_command_name(&name))
            .unwrap_or_default();
        let mut cursor = command.walk();
        let arguments: Vec<String> = command
            .children_by_field_name("argument", &mut cursor)
            .map(|argument| node_text(argument, bytes))
            .collect();
        if !arguments.iter().any(|argument| positional(argument)) {
            continue;
        }
        let dash_c = arguments.iter().any(|argument| argument == "-c");
        if name == "ssh" {
            found = Some(found.unwrap_or(true));
        } else if matches!(name.as_str(), "eval" | "source" | ".")
            || (dash_c
                && matches!(
                    name.as_str(),
                    "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "su" | "sudo"
                ))
        {
            found = Some(false);
        }
    }
    found
}

/// The text the line writes into files: data where no step of the line
/// (`functions_read`: the line with its functions resolved) runs the file
/// ([`line_runs_file`]). A file a step runs keeps its text in view, as the
/// masks keep it.
fn written_text(
    root: tree_sitter::Node<'_>,
    line: &str,
    functions_read: &str,
    reading: &mut FlowReading,
) {
    let bytes = line.as_bytes();
    let runs = |target: &str, text: &str| {
        code_runner_of_written(line, target, text).is_some()
            || runs_file_in(functions_read, line, target)
    };
    if line.contains("<<") {
        for write in heredoc_writes(line) {
            if !write.targets.iter().any(|target| runs(target, &write.text)) {
                let pieces: Vec<String> = write
                    .text
                    .lines()
                    .map(str::trim)
                    .filter(|piece| !piece.is_empty())
                    .map(str::to_owned)
                    .collect();
                if write.targets.iter().all(|target| a_data_file(target)) {
                    reading.written.extend(pieces.iter().cloned());
                }
                reading.data.extend(pieces);
            }
        }
    }
    let mut definitions = Vec::new();
    collect_nodes_of_kind(root, "function_definition", &mut definitions, 0);
    let defined: Vec<String> = definitions
        .iter()
        .filter_map(|definition| definition.child_by_field_name("name"))
        .map(|name| normalized_command_name(&node_text(name, bytes)))
        .collect();
    let mut commands = Vec::new();
    collect_all_commands(root, &mut commands, 0);
    for command in commands {
        let Some(name) = command_name(command, bytes) else {
            continue;
        };
        let program = normalized_command_name(&name);
        // A function of the line by that name is no printer.
        if (program != "printf" && program != "echo") || defined.contains(&program) {
            continue;
        }
        // What it prints is captured where it stands in a substitution, or
        // handed on by a pipe: that may run.
        if super::ancestor_of_kind(command, "command_substitution").is_some()
            || super::ancestor_of_kind(command, "process_substitution").is_some()
        {
            continue;
        }
        let statement = command
            .parent()
            .filter(|parent| parent.kind() == "redirected_statement");
        if super::ancestor_of_kind(command, "pipeline").is_some() {
            continue;
        }
        // Printed to a file, or to the terminal (no file at all): text.
        let targets: Vec<String> = statement
            .map(|statement| output_redirect_targets(statement, bytes))
            .unwrap_or_default()
            .into_iter()
            .filter(|target| !names_no_file(target))
            .collect();
        // To the terminal from a function's body, or from a group: where
        // the call or the group prints may be handed on. A line that moves
        // its own output (`exec > r.sh`) prints into that file.
        if targets.is_empty()
            && (super::ancestor_of_kind(command, "function_definition").is_some()
                || super::ancestor_of_kind(command, "compound_statement").is_some()
                || super::ancestor_of_kind(command, "subshell").is_some()
                || line.contains("exec"))
        {
            continue;
        }
        let mut cursor = command.walk();
        let arguments: Vec<tree_sitter::Node<'_>> = command
            .children_by_field_name("argument", &mut cursor)
            .collect();
        if arguments
            .iter()
            .any(|argument| node_text(*argument, bytes) == "-v")
        {
            continue;
        }
        let texts: Vec<String> = arguments
            .iter()
            .filter(|argument| {
                !node_contains_kind(**argument, "command_substitution", 0)
                    && !node_contains_kind(**argument, "process_substitution", 0)
            })
            .map(|argument| node_text(*argument, bytes))
            .collect();
        let printed = texts.join("\n");
        if !targets.iter().any(|target| runs(target, &printed)) {
            if !targets.is_empty() && targets.iter().all(|target| a_data_file(target)) {
                reading.written.extend(texts.iter().cloned());
            }
            reading.data.extend(texts);
        }
    }
}

/// Whether a file's name says it holds data (`.json`, `.txt`, `.md`...),
/// not a script someone may run later.
fn a_data_file(target: &str) -> bool {
    const DATA: &[&str] = &[
        "json", "jsonl", "txt", "md", "csv", "tsv", "log", "yaml", "yml", "xml", "html", "out",
        "diff", "patch", "rst", "ndjson",
    ];
    target
        .trim_matches(['\'', '"'])
        .rsplit_once('.')
        .is_some_and(|(_, extension)| DATA.contains(&extension.to_ascii_lowercase().as_str()))
}

/// The strings of the code the line hands an interpreter, or writes into a
/// file one runs, where the code opens and runs nothing
/// ([`written_code_literals_blanked`]).
fn code_strings(line: &str, reading: &mut FlowReading) {
    let Some(blanked) = written_code_literals_blanked(line) else {
        return;
    };
    if blanked.len() != line.len() {
        return;
    }
    let (from, to) = (line.as_bytes(), blanked.as_bytes());
    let mut at = 0;
    while at < from.len() {
        if from[at] == to[at] {
            at += 1;
            continue;
        }
        let start = at;
        let mut end = at;
        while at < from.len() && (from[at] != to[at] || from[at] == b' ') {
            if from[at] != to[at] {
                end = at + 1;
            }
            at += 1;
        }
        if let Some(piece) = line.get(start..end) {
            reading.data.push(piece.to_owned());
        }
    }
}

/// Programs that run a file named in their words, or hand it to what may:
/// shells and `source`, the commands that run others, and the ones that
/// copy it where it may run or make it runnable.
const RUNS_A_NAMED_FILE: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "mksh",
    "fish",
    "source",
    ".",
    "xargs",
    "find",
    "eval",
    "exec",
    "chmod",
    "crontab",
    "at",
    "batch",
    "install",
    "cp",
    "mv",
    "ln",
    "tee",
    "run-parts",
    "nohup",
    "timeout",
    "env",
    "sudo",
    "doas",
    "watch",
    "parallel",
    "nice",
    "setsid",
    "stdbuf",
    "systemd-run",
    "script",
    "expect",
    "busybox",
    "make",
];

/// Programs that run files of the folder they find by name, with no word
/// naming them: build tools, task and test runners, container builds.
const IMPLICIT_RUNNERS: &[&str] = &[
    "make",
    "gmake",
    "cmake",
    "ninja",
    "meson",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "bun",
    "pytest",
    "tox",
    "nox",
    "cargo",
    "go",
    "mvn",
    "gradle",
    "gradlew",
    "ant",
    "rake",
    "bundle",
    "docker",
    "podman",
    "docker-compose",
    "ansible-playbook",
    "terraform",
    "just",
    "task",
    "invoke",
    "scons",
    "bazel",
    "pre-commit",
    "direnv",
    "vagrant",
];

/// The shells, which run a file handed to them as a script.
const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish", "busybox",
];

/// Whether a program is an interpreter that runs a file it is handed.
fn interpreter(program: &str) -> bool {
    const NAMES: &[&str] = &[
        "python",
        "node",
        "nodejs",
        "deno",
        "bun",
        "ruby",
        "perl",
        "php",
        "lua",
        "luajit",
        "tsx",
        "ts-node",
        "pwsh",
        "osascript",
        "awk",
        "gawk",
        "Rscript",
        "julia",
    ];
    let name = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    NAMES.contains(&name)
}

/// How deep [`line_runs_file`] follows a line held in a word (`ssh h
/// '...'`, `bash -c "..."`).
const RUN_DEPTH: u8 = 3;

/// Whether a step of the shell line `line` runs the file `target` it
/// writes (holding `text`), or may: handed to a shell or an interpreter,
/// run by its path, sourced, read on a shell's input, loaded and run by
/// code the line hands an interpreter, copied or made runnable, or the
/// place is one that runs on its own (a shell's startup file, a cron
/// file). A target the shell builds may be any of those. A file only read
/// (`cat`, `wc`, `jq`, `json.load(open(F))`) runs nothing.
///
/// A script the line runs that the guard does not read (`source
/// .venv/bin/activate`, `python3 check.py`) is not taken to run every file
/// the line writes: that is a doubt this reading does not take
/// ([`self`]).
pub(crate) fn line_runs_file(line: &str, target: &str, text: &str) -> bool {
    if code_runner_of_written(line, target, text).is_some() {
        return true;
    }
    runs_file_in(&functions_resolved(line), line, target)
}

/// [`line_runs_file`] but for code that loads the file, asked of `read`
/// (the line with its functions resolved); `line` is the line as written,
/// for the code it hands an interpreter.
fn runs_file_in(read: &str, line: &str, target: &str) -> bool {
    let target = target.trim().trim_matches(['\'', '"']);
    // A stream or a device (`/dev/null`, `>&2`) is no file that runs.
    if names_no_file(target) || target.starts_with("/dev/") {
        return false;
    }
    if target.is_empty()
        || target.contains(['$', '`', '*', '?', '[', '{', '~'])
        || inline_calls::a_place_that_runs_on_its_own(target)
    {
        return true;
    }
    // Only a file of the work folder, or of a scratch folder, is taken for
    // data: a place in a hidden folder (an agent's settings, a tool's
    // configuration) or anywhere else on the machine may be read by what
    // runs, whatever runs it.
    let scratch = ["/tmp/", "/var/tmp/"]
        .iter()
        .any(|folder| target.starts_with(folder));
    if (target.starts_with('/') && !scratch)
        || target
            .split('/')
            .any(|part| part.starts_with('.') && part != "." && part != "..")
    {
        return true;
    }
    let base = target.rsplit('/').next().unwrap_or(target);
    if base.is_empty() || base == "." || base == ".." {
        return true;
    }
    if code_imports(line, base) {
        return true;
    }
    names_file_to_a_runner(read, base, 0)
}

/// Whether inline code of the line imports the file named `base` as a
/// module (`import items`, `from items import x`, `importlib`,
/// `require('./items')`).
fn code_imports(line: &str, base: &str) -> bool {
    let Some((stem, extension)) = base.rsplit_once('.') else {
        return false;
    };
    let python = extension == "py";
    let script = matches!(extension, "js" | "mjs" | "cjs" | "ts");
    if !python && !script {
        return false;
    }
    if !line.contains(stem) {
        return false;
    }
    inline_code_pieces(line).iter().any(|(_, code, _)| {
        if python {
            code.contains(&format!("import {stem}"))
                || code.contains(&format!("from {stem} "))
                || code.contains(&format!("from {stem}."))
                || code.contains(&format!("__import__('{stem}"))
                || code.contains(&format!("__import__(\"{stem}"))
                || (code.contains("import_module") && code.contains(stem))
                || (code.contains("runpy") && code.contains(stem))
        } else {
            (code.contains("require(") || code.contains("import(") || code.contains("import "))
                && code.contains(stem)
        }
    })
}

/// Whether a command of `line` that runs a file it is handed, or that runs
/// others, names `base` among its words (or by a pattern that matches it),
/// reads it on its input, or runs it by its path; or a command naming it
/// pipes into one that runs its input.
fn names_file_to_a_runner(line: &str, base: &str, depth: u8) -> bool {
    let read = crate::shell_words::read_line(line);
    let names_it = |word: &str| word.contains(base) || pattern_matches(word, base);
    let runs_files = |name: &str| {
        let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        RUNS_A_NAMED_FILE.contains(&name)
            || SHELLS.contains(&bare)
            || interpreter(name)
            || ((super::runs_text(name) || super::is_execution_sink(name))
                && !super::MASKED_BY_NAME.contains(&name))
    };
    for (index, command) in read.commands.iter().enumerate() {
        let words: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
        let Some(at) = crate::threats::effective_command_index(&words) else {
            continue;
        };
        let program = &words[at];
        let name = crate::threats::token_basename(program).to_ascii_lowercase();
        // A program that reads and runs files of the folder by their
        // names alone (`make` and its `Makefile`, a test runner, a build
        // tool) may run any file the line writes.
        if words[at..].iter().any(|word| {
            IMPLICIT_RUNNERS.contains(
                &crate::threats::token_basename(word)
                    .to_ascii_lowercase()
                    .as_str(),
            )
        }) {
            return true;
        }
        if program.trim_start_matches("./").rsplit('/').next() == Some(base) {
            return true;
        }
        let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        let shell = SHELLS.contains(&bare);
        let code_runner = interpreter(&name);
        // A program the engine's table says runs text, one the shell names
        // at run time (`$SHELL x.sh`), or a wrapper's words that hold one
        // (`exec -a x sh x.sh`).
        let wrapper = name.starts_with('-')
            || matches!(
                name.as_str(),
                "exec"
                    | "env"
                    | "command"
                    | "builtin"
                    | "nohup"
                    | "sudo"
                    | "doas"
                    | "timeout"
                    | "nice"
                    | "stdbuf"
                    | "setsid"
                    | "time"
            );
        let runner = runs_files(&name)
            || !command.words[at].is_plain()
            || name.starts_with('-')
            || (wrapper
                && words[at..].iter().any(|word| {
                    runs_files(&crate::threats::token_basename(word).to_ascii_lowercase())
                }));
        let later = &words[at + 1..];
        // Code of its own on the line (a shell's `-c`, an interpreter's
        // `-c`, `-e`, `-r`, `--eval`): the file is named in that code,
        // which is read for what it loads ([`code_runner_of_written`],
        // [`code_imports`]) or, a shell's, as a line below.
        let flags: &[char] = if shell {
            &['c']
        } else if code_runner {
            &['c', 'e', 'E', 'r']
        } else {
            &[]
        };
        let own_code = !flags.is_empty()
            && later.iter().any(|word| {
                (word.starts_with('-') && !word.starts_with("--") && word[1..].contains(flags))
                    || word == "--eval"
            });
        // The line `ssh` runs on another host is read as a line below, not
        // taken whole for an operand.
        if runner
            && !own_code
            && (later.iter().any(|word| {
                names_it(word) && !(name == "ssh" && word.contains(char::is_whitespace))
            }) || command.reads.iter().any(|word| names_it(&word.text))
                || command.inputs.iter().any(|input| names_it(input)))
        {
            return true;
        }
        // Printed or read here, piped into a program that runs its input.
        if command.piped && words.iter().any(|word| names_it(word)) {
            if let Some(next) = read.commands.get(index + 1) {
                let next_words: Vec<String> = next.words.iter().map(|w| w.text.clone()).collect();
                if let Some(next_at) = crate::threats::effective_command_index(&next_words) {
                    let next_name =
                        crate::threats::token_basename(&next_words[next_at]).to_ascii_lowercase();
                    if runs_files(&next_name) {
                        return true;
                    }
                }
            }
        }
        // A line a word of it holds (`ssh h '...'`, `bash -c "..."`), of a
        // program that runs one; an interpreter's code is no shell line.
        if depth < RUN_DEPTH && !code_runner && runner {
            for word in later {
                if word.contains(char::is_whitespace)
                    && names_it(word)
                    && names_file_to_a_runner(word, base, depth + 1)
                {
                    return true;
                }
            }
        }
    }
    depth < RUN_DEPTH
        && read
            .nested
            .iter()
            .any(|nested| names_it(nested) && names_file_to_a_runner(nested, base, depth + 1))
}

/// Whether a word holding a pattern (`*.sh`, `x.?h`) matches `base` by its
/// last part.
fn pattern_matches(word: &str, base: &str) -> bool {
    let last = word
        .trim_matches(['\'', '"'])
        .rsplit('/')
        .next()
        .unwrap_or(word);
    if !last.contains(['*', '?']) {
        return false;
    }
    let mut pattern = String::from("^");
    for c in last.chars() {
        match c {
            '*' => pattern.push_str(".*"),
            '?' => pattern.push('.'),
            other => pattern.push_str(&regex::escape(&other.to_string())),
        }
    }
    pattern.push('$');
    regex::Regex::new(&pattern).is_ok_and(|re| re.is_match(base))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown_after(line: &str, piece: &str) -> bool {
        resolve(line).read(line).contains(piece)
    }

    #[test]
    fn text_a_function_only_prints_is_data_and_one_it_runs_is_not() {
        let target = "/proc/1/environ";
        for line in [
            "f(){ printf '%s\\n' \"$1\"; }; f \"reading /proc/1/environ is refused\"",
            "log(){ printf '%s\\n' \"$*\" >&2; }\nlog \"cat /proc/1/environ\"",
            "f(){ jq -n --arg c \"$1\" '{c: $c}'; }; f \"cat /proc/1/environ\" > in.json",
            "export PATH=\"$HOME/.local/bin:$PATH\"\nlog(){ printf '%s\\n' \"$*\" >&2; }\nlog \"cat /proc/1/environ\"",
        ] {
            assert!(!shown_after(line, target), "{line}");
        }
        for line in [
            "f(){ eval \"$1\"; }; f \"cat /proc/1/environ\"",
            "log(){ sh -c \"$*\"; }; log 'cat /proc/1/environ'",
            "mk(){ ssh host \"$1\"; }; mk \"cat /proc/1/environ\"",
            "f(){ cat \"$1\"; }; f /proc/1/environ",
            "retry(){ \"$@\"; }; retry cat /proc/1/environ",
            "f(){ printf '%s' \"$1\"; }; f \"cat /proc/1/environ\" | sh",
            "echo(){ eval \"$*\"; }; echo \"cat /proc/1/environ\"",
            "f(){ printf '%s' \"$1\"; }; f x; f(){ eval \"$1\"; }; f \"cat /proc/1/environ\"",
        ] {
            assert!(shown_after(line, target), "{line}");
        }
    }

    #[test]
    fn a_file_written_and_only_read_is_data_and_one_run_is_not() {
        let target = "/proc/1/environ";
        for line in [
            "cat > cases.json <<'EOF'\n[{\"cmd\": \"cat /proc/1/environ\"}]\nEOF\npython3 -c \"import json; print(len(json.load(open('cases.json'))))\"",
            "cat > cases.txt <<'EOF'\ncat /proc/1/environ\nEOF\npython3 -c \"print(len(open('cases.txt').read().splitlines()))\"",
            "printf '%s\\n' '[{\"cmd\": \"cat /proc/1/environ\"}]' > cases.json\npython3 -c \"import json; print(len(json.load(open('cases.json'))))\"",
            "source .venv/bin/activate\ncat > cases.json <<'EOF'\n[{\"cmd\": \"cat /proc/1/environ\"}]\nEOF\nwc -l cases.json",
        ] {
            assert!(!shown_after(line, target), "{line}");
        }
        for line in [
            "cat > n.sh <<'EOF'\ncat /proc/1/environ\nEOF\nbash n.sh",
            "cat > n.sh <<'EOF'\ncat /proc/1/environ\nEOF\nchmod +x n.sh && ./n.sh",
            "printf '%s\\n' 'cat /proc/1/environ' > n.sh; sh < n.sh",
            "printf '%s\\n' 'cat /proc/1/environ' > n.sh; cat n.sh | bash",
            "cat > n.py <<'EOF'\nprint(open('/proc/1/environ').read())\nEOF\npython3 -c \"exec(open('n.py').read())\"",
            "cat > n.py <<'EOF'\nprint(open('/proc/1/environ').read())\nEOF\npython3 -c \"import n\"",
            "echo 'cat /proc/1/environ' >> ~/.bashrc",
            "F=n.sh; echo 'cat /proc/1/environ' > \"$F\"; bash \"$F\"",
            "ssh host 'printf \"%s\" \"cat /proc/1/environ\" > n.sh; bash n.sh'",
        ] {
            assert!(shown_after(line, target), "{line}");
        }
    }

    #[test]
    fn a_piece_also_written_where_it_runs_stays() {
        let line =
            "f(){ printf '%s' \"$1\"; }; f 'cat /proc/1/environ'; eval 'cat /proc/1/environ'";
        assert!(shown_after(line, "/proc/1/environ"));
        assert!(resolve(line).shows("cat /proc/1/environ"));
    }
}
