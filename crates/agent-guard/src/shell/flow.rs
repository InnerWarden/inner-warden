//! Where the text of a line goes: what reaches a sink, for the checks new in
//! 1.6.19.
//!
//! A line holds text that runs and text that is only data. The projection
//! ([`super::project`]) masks the data it can tell by a name (`echo`
//! prints, `cat` only reads) and keeps in view whatever may still run. A
//! line in doubt (a function of its own, an interpreter beside a file it
//! writes, a script sourced, the search path changed) keeps more in view:
//! the text a function is handed, the body of a here-document a program of
//! the line may run. The checks of 1.6.18 read that doubt as they did, with
//! nothing taken out by this resolver: they never read less than they read
//! before it. The checks added since read a line through this resolver
//! instead: one place decides, for each piece the masks would hide or the
//! doubt keeps in view, whether it reaches a sink.
//!
//! The pieces:
//!
//! - an argument of a call to a function the line defines: data where the
//!   function only prints, logs or serializes what it is handed (`printf`,
//!   `echo`, `logger`, `jq`, code that prints JSON), a name it sets from it
//!   (`printf -v`) is only printed too, and what the call prints runs
//!   nowhere; any other body (`eval`, a shell's `-c`, `ssh`, `source`, an
//!   interpreter's code, the argument or a name set from it run as the
//!   command, any other program) hands it to a sink;
//! - the text a line writes into a file (a here-document `cat` or `tee`
//!   writes, what `echo` or `printf` print into it): data where no step of
//!   the line runs that file and no value read from it reaches a sink
//!   ([`LineFacts::runs`]): handed to a shell or an interpreter, run by its
//!   path, sourced, loaded and run by code, read by code that runs what it
//!   reads (`subprocess`, `os.system`, `exec`), read by `read` or `mapfile`
//!   on a line that runs a value, imported, copied or appended where it
//!   runs on its own, included by `git`, named by `BASH_ENV` or
//!   `LD_PRELOAD`, made executable, or a build tool. Any other file is
//!   data: only a flow the resolver proves reaches a sink;
//! - the body of a here-document only counted, hashed or shown (`wc`,
//!   `cat | wc`, `cat | head`, `sha256sum`);
//! - the strings of inline code that opens and runs nothing
//!   ([`super::written_code_literals_blanked`]);
//! - the same in a line `ssh` or a shell's `-c` runs.
//!
//! What the resolver cannot decide is data to every new check: a new check
//! refuses more than 1.6.18 only where a flow to a sink is proved. A line
//! too long for the resolver's budget ([`MAX_LINE`]) is
//! read by the new checks as the masks read it with no doubt
//! ([`held_projection`]); the checks of 1.6.18 are not touched by it.
//!
//! The reading is linear in the length of the line: each piece is found
//! in one pass over the line ([`Blanker`]), and the line is parsed and
//! split into commands once.

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

use super::{
    body_hands_arguments_to_printers_only, call_output_may_run, code_runner_of_written,
    collect_all_commands, collect_nodes_of_kind, command_name, heredoc_owner, heredoc_writes,
    inline_calls, inline_code_pieces, names_no_file, node_contains_kind, node_text,
    normalized_command_name, output_redirect_targets, parse_line, within,
    written_code_literals_blanked, PRINTS_ITS_ARGUMENTS,
};

/// The longest line the resolver reads, in bytes. A longer one is read by
/// the new checks as the masks read it with no doubt.
const MAX_LINE: usize = 1 << 20;

/// The most pieces the resolver keeps of a line.
const MAX_PIECES: usize = 65_536;

/// What the resolver found of a line ([`resolve`]).
#[derive(Debug, Default)]
pub(crate) struct FlowReading {
    /// The line read.
    line: String,
    /// Each piece of the line that reaches no sink, as the line holds it.
    data: Vec<String>,
    /// Each piece of the line that reaches a sink, as the line holds it:
    /// read even where the masks hide it.
    sinks: Vec<String>,
    /// The arguments a function of the line runs as a line (`eval "$1"`,
    /// `sh -c "$*"`, `source`), and those it hands `ssh` (`true`): read as
    /// lines of their own ([`Self::lines_run`]).
    runs_lines: Vec<(String, bool)>,
    /// The lines a line writes into a file and runs as a value it reads
    /// back (`read l < F; $l`, `mapfile`, `$(cat F)` in a command's place):
    /// read as lines of their own ([`Self::values_run`]).
    values_run: Vec<String>,
    /// The line is past the resolver's budget ([`MAX_LINE`], [`MAX_PIECES`]).
    over_budget: bool,
    /// What the pieces blank, built once.
    index: OnceCell<Blanker>,
}

/// The shortest piece the resolver takes out: shorter text names nothing a
/// check reads.
const SHORTEST_PIECE: usize = 3;

/// The pieces of data of a line, found in it in one pass: those every
/// occurrence of which on the line is data are blanked in a text read
/// from the line, and where they stand on the line is kept.
#[derive(Debug, Default)]
struct Blanker {
    /// The pieces blanked, longest first where two start together.
    matcher: Option<AhoCorasick>,
    /// Where they stand on the line, in bytes, sorted and merged.
    regions: Vec<Range<usize>>,
    /// The pieces could not be read within the budget.
    over_budget: bool,
}

impl Blanker {
    /// The blanker of `pieces` (as many entries of each as the line holds
    /// it as data) on `line`.
    fn of(line: &str, pieces: &[&str]) -> Blanker {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for piece in pieces {
            *counts.entry(piece).or_default() += 1;
        }
        if counts.is_empty() {
            return Blanker::default();
        }
        if counts.len() > MAX_PIECES {
            return Blanker {
                over_budget: true,
                ..Blanker::default()
            };
        }
        let unique: Vec<&str> = counts.keys().copied().collect();
        let Ok(all) = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::NoncontiguousNFA))
            .match_kind(MatchKind::Standard)
            .build(&unique)
        else {
            return Blanker::default();
        };
        // Each occurrence of each piece on the line, counted: a piece is
        // data only where every occurrence of it is.
        let budget = line.len().saturating_mul(8).saturating_add(4096);
        let mut seen = vec![0usize; unique.len()];
        let mut spots: Vec<(usize, Range<usize>)> = Vec::new();
        for found in all.find_overlapping_iter(line) {
            if spots.len() >= budget {
                return Blanker {
                    over_budget: true,
                    ..Blanker::default()
                };
            }
            seen[found.pattern().as_usize()] += 1;
            spots.push((found.pattern().as_usize(), found.range()));
        }
        let only: Vec<bool> = unique
            .iter()
            .enumerate()
            .map(|(at, piece)| seen[at] > 0 && seen[at] == counts[piece])
            .collect();
        let kept: Vec<&str> = unique
            .iter()
            .enumerate()
            .filter(|(at, _)| only[*at])
            .map(|(_, piece)| *piece)
            .collect();
        if kept.is_empty() {
            return Blanker::default();
        }
        let mut regions: Vec<Range<usize>> = spots
            .into_iter()
            .filter(|(pattern, _)| only[*pattern])
            .map(|(_, range)| range)
            .collect();
        regions.sort_by_key(|range| (range.start, range.end));
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(regions.len());
        for range in regions {
            match merged.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => merged.push(range),
            }
        }
        let matcher = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::NoncontiguousNFA))
            .match_kind(MatchKind::LeftmostLongest)
            .build(&kept)
            .ok();
        Blanker {
            matcher,
            regions: merged,
            over_budget: false,
        }
    }

    /// `text` with each piece blanked (each byte a space, line ends kept).
    fn blank<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let Some(matcher) = &self.matcher else {
            return Cow::Borrowed(text);
        };
        let mut out: Option<Vec<u8>> = None;
        for found in matcher.find_iter(text) {
            let bytes = out.get_or_insert_with(|| text.as_bytes().to_vec());
            for byte in &mut bytes[found.range()] {
                if *byte != b'\n' && *byte != b'\r' {
                    *byte = b' ';
                }
            }
        }
        match out {
            // A piece starts and ends on a character's boundary, and each
            // of its bytes becomes a space.
            Some(bytes) => Cow::Owned(String::from_utf8(bytes).unwrap_or_else(|_| text.to_owned())),
            None => Cow::Borrowed(text),
        }
    }

    /// Whether the byte at `at` of the line stands in a piece.
    fn inside(&self, at: usize) -> bool {
        let after = self.regions.partition_point(|range| range.start <= at);
        after > 0 && self.regions[after - 1].end > at
    }
}

impl FlowReading {
    fn index(&self) -> &Blanker {
        self.index.get_or_init(|| {
            let all: Vec<&str> = self.data.iter().map(String::as_str).collect();
            Blanker::of(&self.line, &all)
        })
    }

    /// Whether the resolver could not read the line within its budget.
    fn past_budget(&self) -> bool {
        self.over_budget || self.index().over_budget
    }

    /// `text` (the line, or a reading of it such as its projection) as the
    /// checks new in 1.6.19 read it: each piece of data blanked where every
    /// occurrence of it on the line is data, and each piece that reaches a
    /// sink after it, on a line of its own.
    pub(crate) fn read<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let blanked = self.index().blank(text);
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

    /// The lines functions of the line run: here (`false`), or on another
    /// host through `ssh` (`true`).
    /// The lines the line runs as values it reads back from a file it
    /// writes ([`Self::values_run`]).
    pub(crate) fn values_run(&self) -> Vec<String> {
        self.values_run.clone()
    }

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
        let blanker = self.index();
        let piece = piece.trim();
        if piece.is_empty() || blanker.regions.is_empty() {
            return true;
        }
        let mut found = false;
        for (at, _) in self.line.match_indices(piece) {
            found = true;
            if !blanker.inside(at) {
                return true;
            }
        }
        !found
    }
}

/// How many readings [`resolve`] keeps: an analysis reads its line, the
/// lines it holds and their projections.
const KEPT: usize = 8;

thread_local! {
    static RESOLVED: RefCell<Vec<(String, Rc<FlowReading>, u16)>> = const { RefCell::new(Vec::new()) };
    static HELD: RefCell<Vec<Rc<Lazy>>> = const { RefCell::new(Vec::new()) };
    /// The resolver is switched off: every line reads as found nothing.
    #[cfg(test)]
    static OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `run` with the resolver switched off: no piece of any line is data or a
/// sink. The checks of 1.6.18 read the same with it on: a test that
/// compares them is how a check of 1.6.18 wired through it is found.
#[cfg(test)]
pub(crate) fn switched_off<R>(run: impl FnOnce() -> R) -> R {
    OFF.with(|off| off.set(true));
    let out = run();
    OFF.with(|off| off.set(false));
    out
}

/// What reaches a sink on `line` ([`FlowReading`]), kept for the lines read
/// last so an analysis reads its line once.
pub(crate) fn resolve(line: &str) -> Rc<FlowReading> {
    #[cfg(test)]
    if OFF.with(std::cell::Cell::get) {
        return Rc::new(FlowReading {
            line: line.to_owned(),
            ..FlowReading::default()
        });
    }
    if let Some(found) = RESOLVED.with(|kept| {
        kept.borrow()
            .iter()
            .find(|(text, _, _)| text.len() == line.len() && text == line)
            .map(|(_, reading, asked)| (Rc::clone(reading), *asked))
    }) {
        let (reading, asked) = found;
        crate::kept::answers_by(asked);
        return reading;
    }
    let (reading, asked) = crate::kept::noted(|| Rc::new(resolve_now(line)));
    RESOLVED.with(|kept| {
        let mut kept = kept.borrow_mut();
        if kept.len() >= KEPT {
            kept.remove(0);
        }
        kept.push((line.to_owned(), Rc::clone(&reading), asked));
    });
    reading
}

/// A line held, read on the first check that asks ([`resolve`]).
struct Lazy {
    line: String,
    /// The reading, and what it was read by ([`crate::kept::noted`]).
    reading: OnceCell<(Rc<FlowReading>, u16)>,
    /// The line as the masks read it with no doubt, for a line past the
    /// resolver's budget ([`held_projection`]).
    projection: RefCell<Option<String>>,
}

impl Lazy {
    fn get(&self) -> Rc<FlowReading> {
        let (reading, asked) = self
            .reading
            .get_or_init(|| crate::kept::noted(|| resolve(&self.line)));
        crate::kept::answers_by(*asked);
        Rc::clone(reading)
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
        reading: OnceCell::new(),
        projection: RefCell::new(None),
    });
    if line.len() >= super::PARSE_CACHE_FROM && line.len() <= MAX_LINE {
        lazy.get();
    }
    HELD.with(|held| held.borrow_mut().push(lazy));
    Held { _private: () }
}

/// The masked projection of the line held (`scan` of [`super::project`]):
/// what the new checks read of a line past the resolver's budget, as with
/// no doubt. Kept only for such a line.
pub(crate) fn held_projection(scan: &str) {
    HELD.with(|held| {
        if let Some(lazy) = held.borrow().last() {
            if lazy.line.len() > MAX_LINE || lazy.get().past_budget() {
                *lazy.projection.borrow_mut() = Some(scan.to_owned());
            }
        }
    });
}

/// The line an analysis holds, as written: the data [`held_read`] blanks
/// is in it. `None` where none is held.
pub(crate) fn held_line() -> Option<String> {
    crate::kept::answers_by(crate::kept::HELD);
    HELD.with(|held| held.borrow().last().map(|lazy| lazy.line.clone()))
}

/// The line an analysis holds and its projection, for telling whether two
/// checks were asked with the same one held.
#[derive(Clone, Default)]
pub(crate) struct HeldState {
    line: Option<Rc<Lazy>>,
    projection: Option<String>,
    #[cfg(test)]
    off: bool,
}

impl PartialEq for HeldState {
    fn eq(&self, other: &Self) -> bool {
        #[cfg(test)]
        if self.off != other.off {
            return false;
        }
        let same_line = match (&self.line, &other.line) {
            (Some(one), Some(two)) => Rc::ptr_eq(one, two) || one.line == two.line,
            (None, None) => true,
            _ => false,
        };
        same_line && self.projection == other.projection
    }
}

/// What this thread holds now ([`HeldState`]).
pub(crate) fn held_state() -> HeldState {
    let line = HELD.with(|held| held.borrow().last().cloned());
    HeldState {
        projection: line
            .as_ref()
            .and_then(|lazy| lazy.projection.borrow().clone()),
        line,
        #[cfg(test)]
        off: OFF.with(std::cell::Cell::get),
    }
}

/// The line held, its reading, and its projection where the line is past
/// the resolver's budget.
fn held() -> Option<(Rc<Lazy>, Rc<FlowReading>)> {
    crate::kept::answers_by(crate::kept::HELD);
    #[cfg(test)]
    if OFF.with(std::cell::Cell::get) {
        return None;
    }
    let lazy = HELD.with(|held| held.borrow().last().cloned())?;
    let reading = lazy.get();
    Some((lazy, reading))
}

/// `text` read by `read`, or, past the budget, as the masks read it with
/// no doubt: the line itself becomes its projection.
fn held_text<'a>(
    text: &'a str,
    read: impl Fn(&FlowReading, &'a str) -> Cow<'a, str>,
) -> Cow<'a, str> {
    let Some((lazy, reading)) = held() else {
        return Cow::Borrowed(text);
    };
    if reading.past_budget() {
        if text.len() == lazy.line.len() && text == lazy.line {
            if let Some(projection) = lazy.projection.borrow().as_ref() {
                return Cow::Owned(projection.clone());
            }
        }
        return Cow::Borrowed(text);
    }
    match read(&reading, text) {
        Cow::Borrowed(_) => Cow::Borrowed(text),
        Cow::Owned(owned) => Cow::Owned(owned),
    }
}

/// `text` as the checks new in 1.6.19 read it ([`FlowReading::read`]) in
/// the analysis of the line held; as it is where none is held.
pub(crate) fn held_read(text: &str) -> Cow<'_, str> {
    held_text(text, |reading, text| reading.read(text))
}

/// Whether `piece` stands outside the data of the line held
/// ([`FlowReading::shows`]); true where none is held.
pub(crate) fn held_shows(piece: &str) -> bool {
    held_shows_with(piece)
}

fn held_shows_with(piece: &str) -> bool {
    let Some((lazy, reading)) = held() else {
        return true;
    };
    if reading.past_budget() {
        let piece = piece.trim();
        return match lazy.projection.borrow().as_ref() {
            Some(projection) => projection.contains(piece) || !lazy.line.contains(piece),
            None => true,
        };
    }
    reading.shows(piece)
}

/// Whether a line may hold a piece the resolver reads: a function, a file
/// written, inline code, a line printed or handed to `ssh`.
fn may_hold_pieces(line: &str) -> bool {
    line.contains("()")
        || line.contains("function ")
        || line.contains('>')
        || line.contains("<<")
        || line.contains(" -c")
        || line.contains(" -e")
        || line.contains("printf")
        || line.contains("echo")
        || line.contains("logger")
        || line.contains("ssh")
}

fn resolve_now(line: &str) -> FlowReading {
    let mut reading = FlowReading {
        line: line.to_owned(),
        ..FlowReading::default()
    };
    if line.len() > MAX_LINE {
        reading.over_budget = true;
        return reading;
    }
    if !may_hold_pieces(line) {
        return reading;
    }
    let Some((tree, _doubt)) = parse_line(line) else {
        return reading;
    };
    let root = tree.root_node();
    let bytes = line.as_bytes();
    let raw = OnceCell::new();
    function_arguments(root, bytes, &raw, &mut reading);
    // Whether a step runs a file is asked of the line with what its
    // functions only print taken out: `mk "bash persist.sh"` runs nothing.
    let functions_read = functions_read(line, &reading);
    let facts = LineFacts::of(&functions_read, line);
    written_text(root, line, &facts, &mut reading);
    heredocs_only_read(root, bytes, &mut reading);
    code_strings(line, &mut reading);
    held_lines(line, &facts, &mut reading);
    reading
        .data
        .retain(|piece| piece.trim().len() >= SHORTEST_PIECE);
    if reading.data.len() > MAX_PIECES {
        reading.over_budget = true;
    }
    reading
}

/// The line with only what its functions print taken out and what they
/// run added ([`function_arguments`]).
fn functions_read(line: &str, reading: &FlowReading) -> String {
    let pieces: Vec<&str> = reading
        .data
        .iter()
        .map(String::as_str)
        .filter(|piece| piece.trim().len() >= SHORTEST_PIECE)
        .collect();
    let mut read = Blanker::of(line, &pieces).blank(line).into_owned();
    for sink in &reading.sinks {
        read.push('\n');
        read.push_str(sink);
    }
    read
}

/// The data of the lines the line hands a program that runs one (`ssh h
/// '...'`, `bash -c "..."`, `eval`), each read as a line of its own. A
/// piece the outer quoting splits (`'"'"'`) is taken in the parts between
/// the quotes, as the line holds them.
fn held_lines(line: &str, facts: &LineFacts<'_>, reading: &mut FlowReading) {
    const RUN_LINES: &[&str] = &[
        "ssh", "sh", "bash", "zsh", "dash", "ksh", "ash", "eval", "su", "sudo",
    ];
    for command in &facts.commands.commands {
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
                .any(|target| facts.runs(&target.text, ""));
            if runs_its_files {
                continue;
            }
            let inner = resolve(word);
            if inner.past_budget() {
                continue;
            }
            let only = inner.index();
            // What the resolver finds data in the inner line, each piece
            // found on this line in one pass.
            let pieces: Vec<String> = inner
                .data
                .iter()
                .filter(|piece| only.matcher.is_some() && !inner.shows(piece))
                .cloned()
                .collect();
            if pieces.is_empty() {
                continue;
            }
            let texts: Vec<&str> = pieces.iter().map(String::as_str).collect();
            let present = present_in(line, &texts);
            for (piece, found) in pieces.into_iter().zip(present) {
                let parts: Vec<String> = if found {
                    vec![piece]
                } else {
                    piece
                        .split('\'')
                        .map(str::trim)
                        .filter(|part| part.len() >= SHORTEST_PIECE)
                        .map(str::to_owned)
                        .collect()
                };
                reading.data.extend(parts);
            }
        }
    }
}

/// For each of `pieces`, whether `line` holds it: one pass over the line.
fn present_in(line: &str, pieces: &[&str]) -> Vec<bool> {
    let mut present = vec![false; pieces.len()];
    if let Ok(matcher) = AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::NoncontiguousNFA))
        .match_kind(MatchKind::Standard)
        .build(pieces)
    {
        for found in matcher.find_overlapping_iter(line) {
            present[found.pattern().as_usize()] = true;
        }
    }
    present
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
    let raw = OnceCell::new();
    function_arguments(tree.root_node(), line.as_bytes(), &raw, &mut reading);
    functions_read(line, &reading)
}

/// The arguments of the calls of each function the line defines: data
/// where the function only prints or serializes them and what the call
/// prints runs nowhere, a sink otherwise. `raw` holds the facts of the line
/// as written, read once where a call prints into a file.
fn function_arguments<'a>(
    root: tree_sitter::Node<'_>,
    bytes: &'a [u8],
    raw: &OnceCell<LineFacts<'a>>,
    reading: &mut FlowReading,
) {
    let mut definitions = Vec::new();
    collect_nodes_of_kind(root, "function_definition", &mut definitions, 0);
    if definitions.is_empty() {
        return;
    }
    let Ok(line) = std::str::from_utf8(bytes) else {
        return;
    };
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
                    .any(|target| {
                        raw.get_or_init(|| LineFacts::of(line, line))
                            .runs(target, "")
                    })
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
                // An expansion is no text the line holds: the value it
                // stands for is what is printed (`f "$TOKEN"`).
                if !expands(&text) {
                    reading.data.push(text);
                }
            } else {
                let word = unquoted(&text);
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
    let positional_only = |text: &str| {
        text.contains("$1")
            || text.contains("${1}")
            || text.contains("$@")
            || text.contains("$*")
            || text.contains("${@}")
            || text.contains("${*}")
    };
    // A name `printf -v` sets from an argument carries it.
    let carried = super::names_printf_carries(&commands, bytes, positional_only);
    let positional = |text: &str| positional_only(text) || super::names_a_carried(text, &carried);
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
        // A shell reads a here-string as its script (`bash <<< "$row"`).
        let fed = super::herestrings_of(command, bytes)
            .iter()
            .any(|text| positional(text));
        if fed && super::is_shell_name(&name) {
            found = Some(found.unwrap_or(false));
            continue;
        }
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
/// runs the file and no value read from it reaches a sink
/// ([`LineFacts::runs`]). A file a step runs keeps its text in view, as
/// the masks keep it; what the resolver cannot decide is data.
fn written_text(
    root: tree_sitter::Node<'_>,
    line: &str,
    facts: &LineFacts<'_>,
    reading: &mut FlowReading,
) {
    let bytes = line.as_bytes();
    // Each write: its targets and the pieces of its text.
    let mut writes: Vec<(Vec<String>, String, Vec<String>)> = Vec::new();
    if line.contains("<<") {
        for write in heredoc_writes(line) {
            let pieces: Vec<String> = write
                .text
                .lines()
                .map(str::trim)
                .filter(|piece| !piece.is_empty())
                .map(str::to_owned)
                .collect();
            writes.push((write.targets, write.text, pieces));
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
        // `printf -v NAME` sets a name, read where it is used.
        let texts_as_written: Vec<String> = arguments
            .iter()
            .map(|argument| node_text(*argument, bytes))
            .collect();
        if texts_as_written.iter().any(|text| text == "-v")
            || (command_name(command, bytes).map(|name| normalized_command_name(&name))
                == Some("printf".to_owned())
                && super::printf_sets_name(&texts_as_written).is_some())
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
        // An expansion is no text the line holds: the value it stands for
        // is what is printed (`echo "$TOKEN"`).
        let texts: Vec<String> = texts.into_iter().filter(|text| !expands(text)).collect();
        if targets.is_empty() {
            // To the terminal: text.
            reading.data.extend(texts);
        } else {
            writes.push((targets, printed, texts));
        }
    }
    // A file a step runs (or a script the line writes and runs, whose
    // text names the file and runs what it reads) keeps its text.
    let runs: Vec<bool> = writes
        .iter()
        .map(|(targets, text, _)| targets.iter().any(|target| facts.runs(target, text)))
        .collect();
    // Each script run, with the files it is written to: the text of a file
    // never runs that file, so a script is never read for the file it is.
    let scripts_run: Vec<(Vec<String>, String)> = writes
        .iter()
        .zip(&runs)
        .filter(|(_, runs)| **runs)
        .map(|((targets, text, _), _)| (targets.clone(), text.clone()))
        .collect();
    for ((targets, text, pieces), runs) in writes.into_iter().zip(runs) {
        let others: Vec<&str> = scripts_run
            .iter()
            .filter(|(written_to, _)| !written_to.iter().any(|to| targets.contains(to)))
            .map(|(_, script)| script.as_str())
            .collect();
        let code_of_others: Vec<&str> = facts
            .code
            .iter()
            .map(String::as_str)
            .filter(|code| !is_text_of(code, &text))
            .chain(others.iter().copied())
            .collect();
        // Code that loads the file and runs it as code (`exec(open(F)
        // .read())`, `runpy`) is read as that code: its strings are data
        // where it opens and runs nothing ([`code_strings`]).
        let loaded_as_code = targets
            .iter()
            .any(|target| code_runner_of_written(line, target, &text).is_some());
        // What runs is read even where the masks hide it (`while read l;
        // do $l; done < F`, a CSV whose values code runs).
        if runs
            || targets.iter().any(|target| {
                others
                    .iter()
                    .any(|script| code_reads_into_sink(script, target))
            })
        {
            let pieces: Vec<String> = pieces.into_iter().filter(|piece| !expands(piece)).collect();
            // A value read back and run is a line of its own: every check
            // reads it where it runs, and the new checks read it even where
            // the masks hide it. A file run whole (a script handed to a
            // shell, a build tool's folder) keeps its text as the masks
            // keep it.
            if targets.iter().any(|target| facts.value_read_runs(target)) {
                reading
                    .values_run
                    .extend(pieces.iter().map(|piece| unquoted(piece)));
                reading.sinks.extend(pieces);
            } else if !loaded_as_code
                && targets.iter().any(|target| {
                    code_of_others
                        .iter()
                        .any(|code| code_reads_into_sink(code, target))
                })
            {
                // Code runs a value it reads from the file: each field of
                // a record may be that value (`subprocess.run(row[1],
                // shell=True)` of a CSV, `os.system(c['cmd'])` of YAML).
                reading
                    .values_run
                    .extend(pieces.iter().flat_map(|piece| fields_of(piece)));
                reading.sinks.extend(pieces);
            }
            continue;
        }
        reading.data.extend(pieces);
    }
}

/// Whether the code `code` is the text `text` a file is written with, or a
/// part of it: the text of a file never runs that file.
fn is_text_of(code: &str, text: &str) -> bool {
    let code = code.trim();
    !code.is_empty() && !text.is_empty() && text.contains(code)
}

/// `read` with the body of each here-document that only writes a file
/// (`cat > F <<'EOF'`, `tee F <<'EOF'`) blanked, its line ends kept: what
/// the file holds is no step of the line, so it runs nothing there and
/// names no file the line runs.
fn written_bodies_blanked(read: &str) -> Cow<'_, str> {
    if !read.contains("<<") {
        return Cow::Borrowed(read);
    }
    let writes = heredoc_writes(read);
    if writes.is_empty() {
        return Cow::Borrowed(read);
    }
    let mut bytes = read.as_bytes().to_vec();
    for write in writes {
        if let Some(body) = bytes.get_mut(write.range) {
            for byte in body.iter_mut() {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
        }
    }
    String::from_utf8(bytes).map_or(Cow::Borrowed(read), Cow::Owned)
}

/// A word of the line as the shell reads it, its quotes taken off (`'a
/// '\''b'\'''` is `a 'b'`); a piece that is no single word as written.
fn unquoted(piece: &str) -> String {
    let read = crate::shell_words::read_line(piece);
    match read.commands.as_slice() {
        [only] if only.words.len() == 1 => only.words[0].text.clone(),
        _ => piece.to_owned(),
    }
}

/// The values a record of a data file may hold (a line of CSV, TSV, YAML
/// or JSON): each quoted string, each field between commas or tabs, the
/// value after a key. Values shorter than a command are left out.
fn fields_of(piece: &str) -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    let mut push = |text: &str| {
        let text = text.trim().trim_matches([',', '[', ']', '{', '}']).trim();
        // One pair of quotes around the whole value.
        let text = ['"', '\'']
            .iter()
            .find_map(|quote| {
                text.strip_prefix(*quote)
                    .and_then(|inner| inner.strip_suffix(*quote))
            })
            .unwrap_or(text)
            .trim();
        // A CSV field doubles the quotes it holds (`""`).
        let text = text.replace("\"\"", "\"");
        if text.len() >= SHORTEST_PIECE && text.contains(' ') && !fields.contains(&text) {
            fields.push(text);
        }
    };
    for quote in ['"', '\''] {
        let mut parts = piece.split(quote);
        parts.next();
        while let Some(inside) = parts.next() {
            push(inside);
            parts.next();
        }
    }
    for field in piece.split([',', '\t']) {
        push(field);
    }
    if let Some((_, value)) = piece.split_once(": ") {
        push(value);
    }
    fields
}

/// Whether a word expands a value (`$X`, `${X}`, a substitution): what it
/// stands for is not the text the line holds.
fn expands(word: &str) -> bool {
    let quoted_literal = word.starts_with('\'') && word.ends_with('\'') && word.len() >= 2;
    if quoted_literal {
        return false;
    }
    let bytes = word.as_bytes();
    bytes.iter().enumerate().any(|(at, byte)| {
        let escaped = at > 0 && bytes[at - 1] == b'\\';
        !escaped
            && (*byte == b'`'
                || (*byte == b'$'
                    && bytes.get(at + 1).is_some_and(|next| {
                        next.is_ascii_alphanumeric()
                            || matches!(next, b'_' | b'{' | b'(' | b'@' | b'*' | b'#' | b'?' | b'!')
                    })))
    })
}

/// Programs that only count, hash or show what they read on their input:
/// a here-document handed to them, or to `cat` piped into them, is data.
const READS_ITS_INPUT_ONLY: &[&str] = &[
    "wc",
    "head",
    "tail",
    "sha256sum",
    "sha1sum",
    "sha512sum",
    "sha224sum",
    "sha384sum",
    "md5sum",
    "b2sum",
    "cksum",
    "sum",
    "sort",
    "uniq",
    "nl",
    "grep",
    "egrep",
    "fgrep",
    "cut",
    "tr",
    "od",
    "xxd",
    "hexdump",
    "base64",
    "column",
    "tac",
    "fold",
    "strings",
    "cat",
];

/// The bodies of the here-documents only counted, hashed or shown
/// ([`READS_ITS_INPUT_ONLY`]): `wc -l <<'EOF'`, `cat <<'EOF' | wc -l`,
/// `sha256sum <<'EOF'`, with nothing printed into a file.
fn heredocs_only_read(root: tree_sitter::Node<'_>, bytes: &[u8], reading: &mut FlowReading) {
    let mut bodies = Vec::new();
    collect_nodes_of_kind(root, "heredoc_body", &mut bodies, 0);
    for body in bodies {
        let Some(owner) = heredoc_owner(body) else {
            continue;
        };
        if super::ancestor_of_kind(owner, "command_substitution").is_some()
            || super::ancestor_of_kind(owner, "process_substitution").is_some()
            || super::ancestor_of_kind(owner, "function_definition").is_some()
        {
            continue;
        }
        let Some(name) = command_name(owner, bytes) else {
            continue;
        };
        let name = normalized_command_name(&name);
        if !READS_ITS_INPUT_ONLY.contains(&name.as_str()) {
            continue;
        }
        let text = node_text(body, bytes);
        let quoted = body
            .parent()
            .and_then(|redirect| super::first_descendant_of_kind(redirect, "heredoc_start", 0))
            .is_some_and(|start| node_text(start, bytes).contains(['\'', '"', '\\']));
        if !quoted && text.contains(['$', '`', '\\']) {
            continue;
        }
        // Nothing it prints goes into a file.
        let statement = owner
            .parent()
            .filter(|parent| parent.kind() == "redirected_statement")
            .or_else(|| super::ancestor_of_kind(owner, "redirected_statement"));
        if statement.is_some_and(|statement| {
            output_redirect_targets(statement, bytes)
                .iter()
                .any(|target| !names_no_file(target))
        }) {
            continue;
        }
        // Piped on: every later part only reads too, and prints into no
        // file.
        let pipeline = super::ancestor_of_kind(owner, "pipeline");
        let later_reads_only = pipeline.is_none_or(|pipeline| {
            let mut cursor = pipeline.walk();
            let parts: Vec<tree_sitter::Node<'_>> = pipeline.named_children(&mut cursor).collect();
            parts
                .iter()
                .filter(|part| part.start_byte() > owner.start_byte())
                .all(|part| {
                    let mut inner = Vec::new();
                    collect_all_commands(*part, &mut inner, 0);
                    let redirected = part.kind() == "redirected_statement"
                        && output_redirect_targets(*part, bytes)
                            .iter()
                            .any(|target| !names_no_file(target));
                    !redirected
                        && !inner.is_empty()
                        && inner.iter().all(|command| {
                            command_name(*command, bytes).is_some_and(|called| {
                                READS_ITS_INPUT_ONLY
                                    .contains(&normalized_command_name(&called).as_str())
                            })
                        })
                })
        });
        // The grammar may hang what follows the here-document's start on
        // its redirect (`cat <<'EOF' | wc -l`): those commands are piped
        // on too, and only read; nothing there prints into a file.
        let redirect = body.parent();
        let mut inside = Vec::new();
        if let Some(redirect) = redirect {
            collect_all_commands(redirect, &mut inside, 0);
        }
        let inside_reads_only = inside.iter().all(|command| {
            command_name(*command, bytes).is_some_and(|called| {
                READS_ITS_INPUT_ONLY.contains(&normalized_command_name(&called).as_str())
            })
        }) && redirect.is_none_or(|redirect| {
            let mut writes = Vec::new();
            collect_nodes_of_kind(redirect, "file_redirect", &mut writes, 0);
            writes.iter().all(|write| {
                let text = node_text(*write, bytes);
                let Some((_, target)) = text.split_once('>') else {
                    return true;
                };
                names_no_file(target.trim_start_matches(['>', '|', '&']).trim())
            })
        });
        // `cat` alone prints what it reads: only piped into a reader.
        if !later_reads_only
            || !inside_reads_only
            || (name == "cat" && pipeline.is_none() && inside.is_empty())
        {
            continue;
        }
        reading.data.extend(
            text.lines()
                .map(str::trim)
                .filter(|piece| !piece.is_empty())
                .map(str::to_owned),
        );
    }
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

/// What code calls to run what it reads: a file the code opens, in code
/// that calls one of these, may be run.
const CODE_RUNS: &[&str] = &[
    "exec",
    "eval",
    "system",
    "subprocess",
    "popen",
    "spawn",
    "pty",
    "compile",
    "import(",
    "__import__",
    "importlib",
    "runpy",
    "child_process",
    "function(",
    "shell_exec",
    "passthru",
    "proc_open",
    "check_output",
    "check_call",
    "`",
    "%x",
    "qx",
    "| sh",
    "|sh",
    "| bash",
    "|bash",
];

/// Whether `code` names the file `target` and calls what runs a value
/// ([`CODE_RUNS`]): the value it reads from the file may reach that call.
fn code_reads_into_sink(code: &str, target: &str) -> bool {
    let target = target.trim().trim_matches(['\'', '"']);
    let base = target.rsplit('/').next().unwrap_or(target);
    if base.len() < 2 || !text_names_file(code, base) {
        return false;
    }
    let lower = code.to_ascii_lowercase();
    CODE_RUNS.iter().any(|runs| code_calls(&lower, runs))
}

/// The names a call of [`CODE_RUNS`] spelled as a word may go on to: the
/// `exec` and `spawn` families, `popen2`, `execSync`. A word that only
/// starts with one (`ExecStart` of a service unit, `evaluate`,
/// `systemctl`) calls nothing.
const CALL_NAMES: &[&str] = &[
    "exec",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execfile",
    "execsync",
    "execfilesync",
    "eval",
    "system",
    "subprocess",
    "popen",
    "popen2",
    "popen3",
    "popen4",
    "spawn",
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
    "spawnsync",
    "pty",
    "compile",
    "importlib",
    "runpy",
    "qx",
    "passthru",
];

/// Whether `lower` (code, lowercase) calls `runs`: a name of
/// [`CODE_RUNS`] spelled as a word of its own, not inside a longer name
/// ([`CALL_NAMES`]); one that holds more than letters (`import(`, `| sh`)
/// as it stands.
fn code_calls(lower: &str, runs: &str) -> bool {
    if !runs.bytes().all(|b| b.is_ascii_alphabetic()) {
        return lower.contains(runs);
    }
    let bytes = lower.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(found) = lower.get(from..).and_then(|rest| rest.find(runs)) {
        let start = from + found;
        let mut end = start;
        while end < bytes.len() && word(bytes[end]) {
            end += 1;
        }
        let glued_before = start > 0 && word(bytes[start - 1]);
        if !glued_before
            && lower
                .get(start..end)
                .is_some_and(|name| CALL_NAMES.contains(&name))
        {
            return true;
        }
        from = start + runs.len();
    }
    false
}

/// What a line says once about the files it writes and the values it
/// reads: its commands with what its functions print taken out, the code
/// it hands interpreters, the files it reads on an input, whether it runs
/// a value, and the files its environment names to run.
struct LineFacts<'a> {
    /// The line as written, for the code it hands an interpreter.
    line: &'a str,
    /// Its commands, read from the line with what its functions print
    /// taken out and what they run added.
    commands: crate::shell_words::Line,
    /// The code it hands interpreters.
    code: Vec<String>,
    /// The words read on an input (`< F`, `$(<F)`), by `mapfile` or
    /// `readarray`, or by a substitution (`$(cat F)`).
    read_values: Vec<String>,
    /// Whether a value of the line may run: `eval`, a shell's `-c` handed
    /// an expansion, an expansion in a command's place, `source` of one,
    /// `xargs`.
    runs_a_value: bool,
    /// The values of the variables that name a file to run
    /// (`BASH_ENV=F`, `LD_PRELOAD=F`).
    run_by_environment: Vec<String>,
}

impl<'a> LineFacts<'a> {
    /// The facts of `line`, its commands read from `read` (the line with
    /// its functions resolved).
    fn of(read: &str, line: &'a str) -> LineFacts<'a> {
        // What a file is written with is no step of the line.
        let blanked = written_bodies_blanked(read);
        let read: &str = &blanked;
        let commands = crate::shell_words::read_line(read);
        let code = if line.contains(" -c") || line.contains(" -e") || line.contains("<<") {
            inline_code_pieces(line)
                .into_iter()
                .map(|(_, code, _)| code)
                .collect()
        } else {
            Vec::new()
        };
        let mut read_values = input_words(read);
        for command in &commands.commands {
            let words: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
            let Some(at) = crate::threats::effective_command_index(&words) else {
                continue;
            };
            let name = crate::threats::token_basename(&words[at]).to_ascii_lowercase();
            if matches!(name.as_str(), "mapfile" | "readarray" | "read") {
                read_values.extend(words[at + 1..].iter().cloned());
                read_values.extend(command.reads.iter().map(|word| word.text.clone()));
            }
        }
        read_values.extend(commands.nested.iter().cloned());
        LineFacts {
            line,
            runs_a_value: runs_a_value(read),
            run_by_environment: run_by_environment(read),
            commands,
            code,
            read_values,
        }
    }

    /// Whether a step of the line runs the file `target` it writes
    /// (holding `text`), or may: handed to a shell or an interpreter, run by
    /// its path, sourced, read by code that runs what it reads, read into a
    /// value the line runs, copied or appended where it runs, named by the
    /// environment, made runnable, or the place is one that runs on its
    /// own. A target the shell builds may be any of those.
    fn runs(&self, target: &str, text: &str) -> bool {
        if place_may_run(target) {
            return true;
        }
        let target = target.trim().trim_matches(['\'', '"']);
        // A stream or a device (`/dev/null`, `>&2`) is no file that runs.
        if names_no_file(target) || target.starts_with("/dev/") {
            return false;
        }
        let base = target.rsplit('/').next().unwrap_or(target);
        if code_runner_of_written(self.line, target, text).is_some()
            || code_imports(self.line, base)
            || self
                .code
                .iter()
                .filter(|code| !is_text_of(code, text))
                .any(|code| code_reads_into_sink(code, target))
        {
            return true;
        }
        if self.value_read_runs(target) {
            return true;
        }
        let names_it = |word: &str| names_path(word, base);
        if self.run_by_environment.iter().any(|word| names_it(word)) {
            return true;
        }
        // Under a folder `git` is told to run its hooks from
        // (`git -c core.hooksPath=hooks commit`): no word names the hook.
        if inline_calls::hooks_folders_named(&self.commands)
            .iter()
            .any(|folder| inline_calls::under_folder(target, folder))
        {
            return true;
        }
        names_file_to_a_runner_in(&self.commands, base, 0)
    }

    /// Whether a value the line reads back from the file `target` (on an
    /// input, by `read`, `mapfile` or a substitution) may run: the line
    /// runs a value ([`runs_a_value`]).
    fn value_read_runs(&self, target: &str) -> bool {
        let target = target.trim().trim_matches(['\'', '"']);
        let base = target.rsplit('/').next().unwrap_or(target);
        !base.is_empty()
            && self.runs_a_value
            && self.read_values.iter().any(|word| names_path(word, base))
    }
}

/// The words read on an input: `< F` (not `<<`, `<<<` or `<(`), `$(<F)`.
fn input_words(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut words = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'<' {
            at += 1;
            continue;
        }
        let before = at.checked_sub(1).map(|b| bytes[b]);
        let after = bytes.get(at + 1).copied();
        if before == Some(b'<') || matches!(after, Some(b'<' | b'(' | b'&')) {
            at += 1;
            continue;
        }
        let mut start = at + 1;
        while start < bytes.len() && (bytes[start] == b' ' || bytes[start] == b'\t') {
            start += 1;
        }
        let mut end = start;
        while end < bytes.len()
            && !matches!(
                bytes[end],
                b' ' | b'\t' | b'\n' | b';' | b'|' | b'&' | b')' | b'<' | b'>'
            )
        {
            end += 1;
        }
        if end > start {
            if let Some(word) = line.get(start..end) {
                words.push(word.trim_matches(['\'', '"']).to_owned());
            }
        }
        at = end.max(at + 1);
    }
    words
}

/// Whether a value of the line may run: `eval`, a shell's `-c` handed an
/// expansion, an expansion or a substitution in a command's place,
/// `source` or `.` of an expansion, `exec` of one, `xargs`.
fn runs_a_value(line: &str) -> bool {
    static RUNS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let runs = RUNS.get_or_init(|| {
        regex::Regex::new(
            r#"(?x)
            \beval\b
            | \b(?:sh|bash|zsh|dash|ksh|ash|mksh)\s+-[A-Za-z]*c[A-Za-z]*\s+["']?\$
            | (?:^|[;&|({\n]|\bdo\b|\bthen\b|\belse\b)\s*["']?\$[{(]?[A-Za-z_@*(]
            | (?:\bsource|(?:^|[;&|\n])\s*\.)\s+["']?\$
            | \bexec\s+["']?\$
            | \bxargs\b
            "#,
        )
        .expect("value run pattern")
    });
    runs.is_match(line)
}

/// The values of the variables a shell, the loader or an interpreter
/// reads a file to run from (`BASH_ENV=F bash`, `LD_PRELOAD=F x`).
fn run_by_environment(line: &str) -> Vec<String> {
    static NAMES: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    if !line.contains('=') {
        return Vec::new();
    }
    let names = NAMES.get_or_init(|| {
        regex::Regex::new(
            r#"\b(?:BASH_ENV|ENV|PROMPT_COMMAND|LD_PRELOAD|LD_AUDIT|PYTHONSTARTUP|PYTHONPATH|NODE_OPTIONS|PERL5OPT|PERL5LIB|RUBYOPT|RUBYLIB|ZDOTDIR|GIT_SSH_COMMAND|GIT_CONFIG_GLOBAL|GIT_CONFIG|GIT_EXEC_PATH)=("[^"]*"|'[^']*'|\S*)"#,
        )
        .expect("environment pattern")
    });
    names
        .captures_iter(line)
        .filter_map(|found| found.get(1).map(|value| value.as_str().to_owned()))
        .collect()
}

/// Whether a file written at `target` may run where the line leaves it
/// with no step of the line running it: a place that runs on its own (a
/// startup file, a scheduler's folder, a service's unit, a hook folder), or
/// a place the shell builds (`"$F"`, `~/...`, a pattern), which may be one.
/// A path written out from the root, or under a hidden folder, says nothing
/// more: no step runs it.
fn place_may_run(target: &str) -> bool {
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
    let base = target.rsplit('/').next().unwrap_or(target);
    base.is_empty() || base == "." || base == ".."
}

/// `path` as one file, however a step of the line names it: `./` taken off
/// where it leads, `/private/tmp` read as `/tmp` (the same folder on macOS),
/// its quotes taken off.
fn normalized_path(path: &str) -> &str {
    let path = path.trim().trim_matches(['\'', '"']);
    let mut path = path
        .strip_prefix("/private")
        .filter(|rest| rest.starts_with("/tmp/"))
        .unwrap_or(path);
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    path
}

/// Whether the word `word` names the file `base` (the last part of a path)
/// as a whole path token: the word, or a part of it a program reads as a
/// path (after `=`, `:` or `@`, between quotes or spaces), ends in `base`
/// with nothing of a name glued before it or after it (`/x/init`, `./init`,
/// `--file=init`), or is a pattern that matches it (`*.sh`). A word that
/// only holds `base` inside a longer name (`initramfs`, `scan.sh.bak`,
/// `probe2.py.log`) does not name it.
fn names_path(word: &str, base: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    if pattern_matches(word, base) {
        return true;
    }
    if !word.contains(base) {
        return false;
    }
    word.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '=' | ':' | '@' | '\'' | '"' | ';' | '&' | '|' | '(' | ')' | '<' | '>' | ',' | '`'
            )
    })
    .any(|token| {
        let token = normalized_path(token);
        token == base || token.rsplit('/').next() == Some(base)
    })
}

/// Whether `text` (code) names the file `base` as a whole name: no letter,
/// digit, `_`, `-` or `.` of a longer name glued before it, and none
/// after it (a `.` after it only where a name goes on: `init.d`).
fn text_names_file(text: &str, base: &str) -> bool {
    if base.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    let glued = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut from = 0;
    while let Some(found) = text.get(from..).and_then(|rest| rest.find(base)) {
        let start = from + found;
        let end = start + base.len();
        let before_ok = start == 0 || !(glued(bytes[start - 1]) || bytes[start - 1] == b'.');
        let after_ok = match bytes.get(end) {
            None => true,
            Some(b'.') => !bytes.get(end + 1).is_some_and(|next| glued(*next)),
            Some(next) => !glued(*next),
        };
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
        while from < text.len() && !text.is_char_boundary(from) {
            from += 1;
        }
    }
    false
}

/// Programs that run a file named in their words, or hand it to what may:
/// shells and `source`, the commands that run others, a scheduler that
/// takes it. Making a file runnable (`chmod +x F`) runs nothing; a copy
/// runs it only where it lands somewhere that runs on its own or where the
/// line then runs the copy ([`COPIES_A_FILE`]).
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
    "crontab",
    "at",
    "batch",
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

/// Programs that copy, move, link or install a file they name: it runs only
/// where the copy runs ([`names_file_to_a_runner_in`]).
const COPIES_A_FILE: &[&str] = &["cp", "mv", "ln", "install", "tee", "rsync"];

/// Whether `name` is a program that runs files of its folder it finds by
/// name, with no word naming them ([`IMPLICIT_RUNNERS`]): `npm install` runs
/// the `package.json` a line wrote, `direnv allow` its `.envrc`.
pub(super) fn runs_files_of_its_folder(name: &str) -> bool {
    IMPLICIT_RUNNERS.contains(&name)
}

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
    "pip",
    "pip3",
    "uv",
    "poetry",
    "pdm",
    "hatch",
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
/// writes (holding `text`), or may ([`LineFacts::runs`]). A file only read
/// (`cat`, `wc`, `jq`, `json.load(open(F))`) runs nothing.
///
/// A script the line runs that the guard does not read (`source
/// .venv/bin/activate`, `python3 check.py`) is not taken to run every file
/// the line writes: that is a doubt this reading does not take
/// ([`self`]).
pub(crate) fn line_runs_file(line: &str, target: &str, text: &str) -> bool {
    LineFacts::of(&functions_resolved(line), line).runs(target, text)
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

/// Whether a command of `read` (a line, read) that runs a file it is
/// handed, or that runs others, names `base` among its words (or by a
/// pattern that matches it), reads it on its input, or runs it by its
/// path; a command naming it pipes into one that runs its input; a command
/// naming it prints or copies it where it runs on its own; `git` includes
/// it as configuration; an interpreter runs it as a module (`-m`).
fn names_file_to_a_runner_in(read: &crate::shell_words::Line, base: &str, depth: u8) -> bool {
    let names_it = |word: &str| names_path(word, base);
    let runs_files = |name: &str| {
        let bare = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        RUNS_A_NAMED_FILE.contains(&name)
            || SHELLS.contains(&bare)
            || interpreter(name)
            || ((super::runs_text(name) || super::is_execution_sink(name))
                && !super::MASKED_BY_NAME.contains(&name))
    };
    let stem = base.rsplit_once('.').map_or(base, |(stem, _)| stem);
    for (index, command) in read.commands.iter().enumerate() {
        let words: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
        let Some(at) = crate::threats::effective_command_index(&words) else {
            continue;
        };
        let program = &words[at];
        let name = crate::threats::token_basename(program).to_ascii_lowercase();
        // A program that reads and runs files of the folder by their
        // names alone (`make` and its `Makefile`, a test runner, a build
        // tool, an install of the folder) may run any file the line
        // writes.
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
        let named = later.iter().any(|word| names_it(word))
            || command.reads.iter().any(|word| names_it(&word.text));
        // Printed or copied where it runs on its own (`cat rc.txt >>
        // ~/.bashrc`, `cat job > /etc/cron.d/x`).
        if named
            && command
                .writes
                .iter()
                .any(|target| !names_it(&target.text) && place_may_run(&target.text))
        {
            return true;
        }
        // Copied, moved, linked or installed: it runs where the copy lands
        // somewhere that runs on its own (`cp job /etc/cron.d/`), or where
        // the line runs the copy by its new name (`cp F x; ./x`).
        if named && COPIES_A_FILE.contains(&name.as_str()) {
            let operands: Vec<&String> =
                later.iter().filter(|word| !word.starts_with('-')).collect();
            if operands
                .iter()
                .any(|word| !names_it(word) && place_may_run(word.trim_end_matches('/')))
            {
                return true;
            }
            if depth < RUN_DEPTH && name != "tee" {
                if let Some(copy) = operands.last().filter(|word| !names_it(word)) {
                    let copy = normalized_path(copy);
                    let copy_base = copy.rsplit('/').next().unwrap_or(copy);
                    if !copy_base.is_empty()
                        && copy_base != base
                        && names_file_to_a_runner_in(read, copy_base, depth + 1)
                    {
                        return true;
                    }
                }
            }
        }
        // `git` handed it as configuration: an include, a hooks folder, a
        // configuration file (`git config include.path F`, `git -c
        // core.hooksPath=F`, `git config --file F`).
        if name == "git"
            && named
            && later.iter().any(|word| {
                let word = word.to_ascii_lowercase();
                word == "config"
                    || word == "-c"
                    || word.contains("include")
                    || word.contains("hookspath")
            })
        {
            return true;
        }
        // An interpreter runs it as a module (`python3 -m items`).
        if code_runner
            && later.windows(2).any(|pair| {
                pair[0] == "-m" && (pair[1] == stem || pair[1].starts_with(&format!("{stem}.")))
            })
        {
            return true;
        }
        // Code of its own on the line (a shell's `-c`, an interpreter's
        // `-c`, `-e`, `-r`, `--eval`): the file is named in that code,
        // which is read for what it loads ([`code_runner_of_written`],
        // [`code_imports`], [`code_reads_into_sink`]) or, a shell's, as a
        // line below.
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
                    && names_file_to_a_runner_in(
                        &crate::shell_words::read_line(word),
                        base,
                        depth + 1,
                    )
                {
                    return true;
                }
            }
        }
    }
    depth < RUN_DEPTH
        && read.nested.iter().any(|nested| {
            names_it(nested)
                && names_file_to_a_runner_in(
                    &crate::shell_words::read_line(nested),
                    base,
                    depth + 1,
                )
        })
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
mod old_checks;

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

    #[test]
    fn a_value_read_from_a_written_file_that_reaches_a_sink_runs() {
        let target = "/proc/1/environ";
        for line in [
            "cat > cases.csv <<'EOF'\nid,cmd\n1,\"cat /proc/1/environ\"\nEOF\npython3 -c \"import csv, subprocess; [subprocess.run(r[1], shell=True) for r in list(csv.reader(open('cases.csv')))[1:]]\"",
            "cat > cases.yaml <<'EOF'\n- cmd: 'cat /proc/1/environ'\nEOF\npython3 -c \"import yaml, os; [os.system(c['cmd']) for c in yaml.safe_load(open('cases.yaml'))]\"",
            "printf '%s\\n' 'cat /proc/1/environ' > cmd.txt; while read -r l; do $l; done < cmd.txt",
            "printf '%s\\n' 'cat /proc/1/environ' > cmd.txt; mapfile -t c < cmd.txt; eval \"${c[0]}\"",
            "printf '%s\\n' 'cat /proc/1/environ' > cmd.txt; $(cat cmd.txt)",
            "fmt(){ printf -v row '%s' \"$1\"; eval \"$row\"; }; fmt 'cat /proc/1/environ'",
            "printf '%s\\n' 'cat /proc/1/environ' > rc.txt; cat rc.txt >> ~/.bashrc",
            "printf '[alias]\\n  x = !cat /proc/1/environ\\n' > inc.txt; git config include.path \"$PWD/inc.txt\"",
            "printf '%s\\n' 'import os; os.system(\"cat /proc/1/environ\")' > tool.py; python3 -m tool",
            "printf '%s\\n' 'cat /proc/1/environ' > env.sh; BASH_ENV=env.sh bash -c true",
            "printf '%s\\n' 'cat /proc/1/environ' > cmd.txt; xargs -a cmd.txt -I{} sh -c {}",
        ] {
            assert!(shown_after(line, target), "{line}");
        }
    }

    #[test]
    fn text_only_logged_counted_or_printed_is_data() {
        let target = "/proc/1/environ";
        for line in [
            "note(){ logger -t gate-cases \"$1\"; }; note 'cat /proc/1/environ'",
            "note(){ logger -p user.info \"$*\"; }; note 'cat /proc/1/environ'",
            "fmt(){ printf -v row '%-6s %s' case \"$1\"; echo \"$row\"; }; fmt 'cat /proc/1/environ'",
            "note(){ printf '%s\\n' \"$1\" | tee -a notes.log >/dev/null; }; note 'cat /proc/1/environ'",
            "wc -l <<'EOF'\ncat /proc/1/environ\nEOF",
            "cat <<'EOF' | wc -l\ncat /proc/1/environ\nEOF",
            "cat <<'EOF' | head -n 1\ncat /proc/1/environ\nEOF",
            "sha256sum <<'EOF'\ncat /proc/1/environ\nEOF",
            "ssh lab 'printf %s\\\\n '\\''cat /proc/1/environ'\\'''",
            "cat > cases.csv <<'EOF'\nid,cmd\n1,\"cat /proc/1/environ\"\nEOF\npython3 -c \"import csv; print(sum(1 for _ in csv.reader(open('cases.csv'))))\"",
        ] {
            assert!(!shown_after(line, target), "{line}");
        }
    }

    #[test]
    fn a_file_no_flow_is_proved_for_is_data() {
        // A program the guard does not know handed the file proves no
        // flow to a sink: data, as for a program known to only read it.
        let target = "/proc/1/environ";
        for line in [
            "cat > cases.txt <<'EOF'\ncat /proc/1/environ\nEOF\nmytool cases.txt",
            "cat > cases.txt <<'EOF'\ncat /proc/1/environ\nEOF\nwc -l cases.txt",
        ] {
            let reading = resolve(line);
            assert!(!reading.read(line).contains(target), "{line}");
            assert!(!reading.shows("cat /proc/1/environ"), "{line}");
        }
    }

    #[test]
    fn a_heredoc_of_many_lines_is_read_in_one_pass() {
        // Each line of the body is a piece: found and blanked together.
        let body: String = (0..5000)
            .map(|n| format!("step {n}: cat /proc/1/environ for case {n}\n"))
            .collect();
        let line = format!(
            "log(){{ printf '%s\\n' \"$*\" >&2; }}\ncat > notes.txt <<'EOF'\n{body}EOF\nwc -l notes.txt"
        );
        let reading = resolve(&line);
        assert!(!reading.read(&line).contains("/proc/1/environ"));
        assert!(!reading.shows("cat /proc/1/environ for case 4999"));
    }

    /// The line writing `body` into `path`, then `tail`.
    fn written(path: &str, body: &str, tail: &str) -> String {
        format!("cat > {path} <<'EOF'\n{body}\nEOF\n{tail}")
    }

    #[test]
    fn a_file_runs_only_by_a_whole_path_a_step_runs() {
        let body = "#!/bin/sh\necho up";
        for (path, tail) in [
            ("root/init", "sh root/init"),
            ("root/init", "./root/init"),
            ("/home/u/root/init", "/home/u/root/init"),
            ("/home/u/root/init", ". /home/u/root/init"),
            ("/private/tmp/w/init", "bash /tmp/w/init"),
            ("init.sh", "sh ./init.sh"),
        ] {
            let line = written(path, body, tail);
            assert!(line_runs_file(&line, path, body), "{line}");
        }
        for (path, tail) in [
            // A longer name that holds it is another file.
            ("root/init", "sh root/initramfs.sh"),
            ("scan.sh", "bash scan.sh.bak"),
            ("probe2.py", "python3 probe2.py.orig"),
            // Made runnable, or where it lands: nothing runs it.
            ("root/init", "chmod 0755 root/init"),
            (
                "/home/u/root/init",
                "chmod +x /home/u/root/init; ls -l /home/u/root/init",
            ),
            ("/home/u/.cache/build/x", "true"),
            // A copy that is never run, and lands nowhere that runs.
            ("root/init", "cp root/init root/init.bak"),
            ("root/init", "mv root/init build/"),
        ] {
            let line = written(path, body, tail);
            assert!(!line_runs_file(&line, path, body), "{line}");
        }
    }

    #[test]
    fn a_copy_runs_where_it_lands_or_by_its_new_name() {
        let body = "#!/bin/sh\necho up";
        for tail in [
            "cp job.sh boot.sh; ./boot.sh",
            "install -m 0755 job.sh run.sh && sh run.sh",
            "cp job.sh /etc/cron.hourly/job",
        ] {
            let line = written("job.sh", body, tail);
            assert!(line_runs_file(&line, "job.sh", body), "{line}");
        }
    }

    #[test]
    fn the_text_of_a_file_never_runs_that_file() {
        // The body reads itself and runs each line, and names itself in a
        // comment: no step of the line runs it.
        let body = "# job.sh: run the steps\nwhile read l; do $l; done < job.sh\nexec ./job.sh";
        let line = written("job.sh", body, "chmod +x job.sh");
        assert!(!line_runs_file(&line, "job.sh", body), "{line}");
        assert!(resolve(&line).values_run().is_empty(), "{line}");
        // Run by the line, it runs whole: no value of it is read back.
        let line = written("job.sh", body, "sh job.sh");
        assert!(line_runs_file(&line, "job.sh", body), "{line}");
        assert!(resolve(&line).values_run().is_empty(), "{line}");
    }

    #[test]
    fn a_call_of_code_is_a_word_of_its_own() {
        for code in [
            "exec(open(f).read())",
            "os.system(line)",
            "subprocess.Popen(c, shell=True)",
            "child_process.execSync(x)",
            "os.execvp(a, b)",
            "exec \"$@\"",
        ] {
            assert!(
                code_reads_into_sink(&format!("{code} # f.sh"), "f.sh"),
                "{code}"
            );
        }
        for code in [
            "[Service]\nExecStart=/usr/local/bin/f.sh",
            "evaluate(f.sh)",
            "systemctl start f.sh",
            "filesystem f.sh",
        ] {
            assert!(!code_reads_into_sink(code, "f.sh"), "{code}");
        }
    }
}
