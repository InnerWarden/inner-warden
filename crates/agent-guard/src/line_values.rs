//! The values a line gives its own names, each read in where the name is
//! used: the value in effect at that point. Where the text cannot settle it
//! (a value taken away under a condition, in a function body or a pipeline;
//! a name made another name's with `declare -n`) the value before stays a
//! candidate, or the name is left as written: an unknown value never puts
//! out a known one. A value set under a condition (`false && D=build`)
//! is read both ways: set, and passed over for the one before it.
//!
//! The reading [`crate::threats::assignment_readings`] gives a name the first
//! value the line gives it, wherever it is used. That reads a name used
//! before it is set (`rm -rf $X; X=/`), one taken away (`unset X`, `read X`),
//! one set in a subshell that has closed (`(X=/); rm -rf $X`) and one set in
//! front of a command, which the shell expands before the value holds
//! (`X=/ rm -rf $X`), as the value; and a name set again before it is used
//! (`X=/; rm -rf $X; X=build`) could not be read at all (review of #364).
//!
//! Here each `$NAME` is read against what happened to the name before it,
//! in the scopes that are still open there: a subshell, a substitution and a
//! quoted string (a line handed to another shell) each open one, whose
//! assignments end with it; a string handed to `eval` runs in the same shell
//! and opens none. A value set in front of a command reaches only that
//! command (`X=/ sh -c 'rm -rf $X'`; in `X=/ rm -rf $X` it stays a candidate
//! beside the value from outside the line). A value is read with
//! the values in effect where it is assigned, so names that refer to one
//! another (`X=$Y; Y=$X`) end at once.
//!
//! PURE: nothing is run; the text is only read.

use std::collections::HashMap;

use crate::threats::{assigned_value, parameter_operation, printed_literal_value};

/// How far back past events that do not reach a use (a closed subshell, a
/// value in front of another command) a use looks for its value. Past it the
/// name is left as written: a line of a thousand closed subshells that each
/// set the name is not read a thousand times per use.
const LOOK_BACK: usize = 64;

/// What one event does to a name from where it takes effect.
enum Effect {
    /// A value, with the names in it still to be read.
    Value(String),
    /// `NAME+=text`: the value before, then this.
    Append(String),
    /// A value the line does not show: read from input, taken away, from a
    /// substitution, a loop over several words.
    Unknown,
}

/// One thing the line does to a name.
struct Event {
    /// Where the assignment is written: the names in its value are read here.
    head: usize,
    /// Where it takes effect.
    from: usize,
    /// Where the scope it was made in closes.
    until: usize,
    /// For a value set in front of a command, where that command ends.
    prefix_until: Option<usize>,
    effect: Effect,
    /// The value with its own names read, once worked out.
    resolved: Option<String>,
    /// Whether the value as written is plain ([`plain`]).
    plain: bool,
    /// A value taken away or hidden only maybe: under a condition, in a
    /// function body, in a pipeline. The value before stays a candidate.
    maybe: bool,
    /// For a value set only under a condition, where it surely holds
    /// ([`Condition`]); `None` for one set wherever the line runs.
    condition: Option<Condition>,
}

/// Where a value set under a condition surely holds: after `&&` or `||`,
/// in a pipeline (each part a subshell in bash), in a list run in the
/// background, inside an `if`, a loop body, a `case` branch or a `{ }`
/// group (a function body among them). A use it may not hold for reads
/// the value before it as well, or the name as written: `D=$HOME; false &&
/// D=build; rm -rf "$D/"` removes the home folder.
#[derive(Clone, Copy)]
struct Condition {
    /// Where a use stops being sure the value was set. After `&&`: where
    /// the commands joined to it by `&&` alone end; a use before that runs
    /// only once the value was set (`cd p && D=build && rm -rf "$D/"`).
    /// After `||`, or in a part of a pipeline: where its own command ends;
    /// a command after it runs when the one before `||` succeeded and the
    /// value was passed over (`[ -d b ] || D=build && rm -rf "$D/"`), and a
    /// part of a pipeline is a subshell. In a list a lone `&` ends, run in
    /// a subshell in the background: no later than that `&`.
    joined_until: Option<usize>,
    /// The branch of a block it is set in ([`branches`]): a use outside it
    /// may run without it.
    branch: Option<(usize, usize)>,
}

impl Condition {
    /// Whether a use at `at` may run without the value having been set.
    fn misses(&self, at: usize) -> bool {
        self.joined_until.is_some_and(|until| at >= until)
            || self
                .branch
                .is_some_and(|(open, close)| at < open || at >= close)
    }
}

/// Whether a value can be read into the line as text: a path, a word, an
/// option, other names (`$HOME`, `${X}`), or plain text and names
/// together (`$HOME/x`, `$PWD/build`). A value with quotes, a
/// substitution, a blank or a glob in it is text the shell never reads again
/// once expanded (`X='a[$(curl ...)]'; echo "$X"` prints it), which a
/// reading as text would turn into code: a line that uses one is not read
/// for its values at all, and keeps the rules that read values themselves.
fn plain(value: &str) -> bool {
    let mut rest = value;
    while let Some(c) = rest.chars().next() {
        if let Some(after) = rest.strip_prefix('$') {
            let (inner, braced) = match after.strip_prefix('{') {
                Some(inner) => (inner, true),
                None => (after, false),
            };
            let end = inner
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            if end == 0 || inner.as_bytes()[0].is_ascii_digit() {
                return false;
            }
            rest = if braced {
                match inner[end..].strip_prefix('}') {
                    Some(next) => next,
                    None => return false,
                }
            } else {
                &inner[end..]
            };
            continue;
        }
        if !(c.is_ascii_alphanumeric()
            || matches!(
                c,
                '/' | '.' | '_' | '-' | '~' | '+' | ':' | ',' | '@' | '%' | '='
            ))
        {
            return false;
        }
        rest = &rest[c.len_utf8()..];
    }
    true
}

/// Where each byte stands: its innermost scope, where scopes close, and
/// whether the byte is inside single quotes at some level.
struct Layout {
    scope: Vec<u32>,
    close: Vec<usize>,
    single: Vec<bool>,
    /// The innermost quote or paren each byte is in, and where each ends
    /// (past its closing quote): an assignment's value ends with it.
    frame: Vec<u32>,
    frame_close: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum Frame {
    Paren,
    Single,
    Double,
    /// A `\"` pair inside double quotes: a quote of the shell the string
    /// is handed to.
    Inner,
}

/// Whether the text before `at` ends in the word `eval`.
fn after_eval(text: &str, at: usize) -> bool {
    let before = text[..at].trim_end();
    before.strip_suffix("eval").is_some_and(|rest| {
        rest.is_empty() || rest.ends_with(|c: char| c.is_whitespace() || ";&|(".contains(c))
    })
}

/// A frame pushed: the frame, the scope inside it, whether the frame
/// opened that scope, and the frame's own number.
type Open = (Frame, u32, bool, u32);

/// Where scopes and frames close, by number.
struct Closes {
    scope: Vec<usize>,
    frame: Vec<usize>,
}

fn push(frames: &mut Vec<Open>, closes: &mut Closes, n: usize, frame: Frame, opens: bool) {
    let outer = frames.last().map_or(0, |f| f.1);
    closes.frame.push(n);
    let number = u32::try_from(closes.frame.len() - 1).unwrap_or(u32::MAX);
    if opens {
        closes.scope.push(n);
        let id = u32::try_from(closes.scope.len() - 1).unwrap_or(u32::MAX);
        frames.push((frame, id, true, number));
    } else {
        frames.push((frame, outer, false, number));
    }
}

fn pop(frames: &mut Vec<Open>, closes: &mut Closes, end: usize) {
    if let Some((_, id, opened, number)) = frames.pop() {
        if let Some(slot) = closes.frame.get_mut(number as usize) {
            *slot = end;
        }
        if opened {
            if let Some(slot) = closes.scope.get_mut(id as usize) {
                *slot = end;
            }
        }
    }
}

fn layout(text: &str) -> Layout {
    let b = text.as_bytes();
    let n = b.len();
    let mut scope = vec![0u32; n];
    let mut single = vec![false; n];
    let mut frame = vec![0u32; n];
    let mut close = Closes {
        scope: vec![n],
        frame: vec![n],
    };
    let mut frames: Vec<Open> = Vec::new();
    let mut singles = 0usize;
    let mut i = 0;
    while i < n {
        let here = frames.last().map_or(0, |f| f.1);
        let inside = frames.last().map_or(0, |f| f.3);
        scope[i] = here;
        single[i] = singles > 0;
        frame[i] = inside;
        let top = frames.last().map(|f| f.0);
        let next = b.get(i + 1).copied();
        // A backslash takes the byte after it along, in the same place.
        if b[i] == b'\\' && i + 1 < n {
            scope[i + 1] = here;
            single[i + 1] = singles > 0;
            frame[i + 1] = inside;
        }
        match b[i] {
            b'\\' if top == Some(Frame::Double) && next == Some(b'"') => {
                push(&mut frames, &mut close, n, Frame::Inner, true);
                i += 2;
                continue;
            }
            b'\\' if top == Some(Frame::Inner) && next == Some(b'"') => {
                pop(&mut frames, &mut close, i + 2);
                i += 2;
                continue;
            }
            b'\\' if !(top == Some(Frame::Single) && next == Some(b'\'')) => {
                i += 2;
                continue;
            }
            b'\'' if top == Some(Frame::Single) => {
                pop(&mut frames, &mut close, i + 1);
                singles = singles.saturating_sub(1);
            }
            b'\'' if singles > 0 => {
                while let Some((kind, _, _, _)) = frames.last().copied() {
                    pop(&mut frames, &mut close, i + 1);
                    if kind == Frame::Single {
                        singles = singles.saturating_sub(1);
                        break;
                    }
                }
            }
            b'\'' if matches!(top, Some(Frame::Double | Frame::Inner)) => {}
            b'\'' => {
                push(
                    &mut frames,
                    &mut close,
                    n,
                    Frame::Single,
                    !after_eval(text, i),
                );
                singles += 1;
            }
            b'"' if top == Some(Frame::Double) => pop(&mut frames, &mut close, i + 1),
            b'"' if top == Some(Frame::Inner) => {
                pop(&mut frames, &mut close, i + 1);
                if frames.last().map(|f| f.0) == Some(Frame::Double) {
                    pop(&mut frames, &mut close, i + 1);
                }
            }
            b'"' => push(
                &mut frames,
                &mut close,
                n,
                Frame::Double,
                !after_eval(text, i),
            ),
            b'(' if !matches!(top, Some(Frame::Double | Frame::Inner))
                || (i > 0 && b[i - 1] == b'$') =>
            {
                push(&mut frames, &mut close, n, Frame::Paren, true);
            }
            b')' if top == Some(Frame::Paren) => pop(&mut frames, &mut close, i + 1),
            _ => {}
        }
        i += 1;
    }
    Layout {
        scope,
        close: close.scope,
        single,
        frame,
        frame_close: close.frame,
    }
}

/// The words of a builtin's arguments from `at` up to the end of its
/// command, with where each ends; at most 64.
fn words_from(text: &str, mut at: usize) -> Vec<(String, usize)> {
    let b = text.as_bytes();
    let mut words = Vec::new();
    while words.len() < 64 {
        while at < b.len() && matches!(b[at], b' ' | b'\t') {
            at += 1;
        }
        if at >= b.len() || b";&|<>()\n".contains(&b[at]) {
            break;
        }
        let start = at;
        if matches!(b[at], b'\'' | b'"') {
            let quote = b[at];
            at += 1;
            while at < b.len() && b[at] != quote {
                at += 1;
            }
            at = (at + 1).min(b.len());
        } else {
            while at < b.len() && !b" \t;&|<>()\n".contains(&b[at]) {
                at += 1;
            }
        }
        words.push((text[start..at].to_owned(), at));
    }
    words
}

fn is_identifier(word: &str) -> bool {
    let mut chars = word.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The names a builtin gives a value the line does not show, or takes away:
/// `unset NAME` (not `unset -f`), `read [options] NAME...`, `mapfile NAME`,
/// `getopts spec NAME`, `printf -v NAME`. The options that take an argument
/// are each builtin's own (`read -s` and `mapfile -t` take none), so the
/// name after them is read as the name. One reading for this module and
/// [`crate::threats`].
pub(crate) fn names_taken_by(builtin: &str, words: &[&str]) -> Vec<String> {
    let mut names = Vec::new();
    let mut takes_argument = false;
    let mut argument_is_name = false;
    let mut first_operand = true;
    let mut options_done = false;
    for word in words {
        let word = word.trim_matches(['\'', '"']);
        if takes_argument {
            takes_argument = false;
            if argument_is_name && is_identifier(word) {
                names.push(word.to_owned());
            }
            continue;
        }
        if word == "--" && !options_done {
            options_done = true;
            continue;
        }
        if !options_done && word.starts_with('-') && word.len() > 1 {
            match builtin {
                "unset" if word.contains('f') => return Vec::new(),
                "read" | "mapfile" | "readarray" => {
                    let with_argument = if builtin == "read" {
                        "adinNptu"
                    } else {
                        "dnOsuCc"
                    };
                    // The first letter in a cluster that takes an argument
                    // takes the rest of the word, or the next word.
                    let letters = &word[1..];
                    if let Some(at) = letters.find(|c| with_argument.contains(c)) {
                        let letter = letters.as_bytes()[at];
                        let glued = &letters[at + 1..];
                        if glued.is_empty() {
                            takes_argument = true;
                            argument_is_name = builtin == "read" && letter == b'a';
                        } else if builtin == "read" && letter == b'a' && is_identifier(glued) {
                            names.push(glued.to_owned());
                        }
                    }
                }
                "printf" => match word.strip_prefix("-v") {
                    Some("") => {
                        takes_argument = true;
                        argument_is_name = true;
                    }
                    Some(name) if is_identifier(name) => names.push(name.to_owned()),
                    _ => {}
                },
                _ => {}
            }
            continue;
        }
        match builtin {
            "printf" => break,
            "getopts" if first_operand => {}
            _ if is_identifier(word) => names.push(word.to_owned()),
            _ => {}
        }
        first_operand = false;
    }
    names
}

fn names_taken(builtin: &str, words: &[(String, usize)]) -> Vec<String> {
    let words: Vec<&str> = words.iter().map(|(word, _)| word.as_str()).collect();
    names_taken_by(builtin, &words)
}

/// The value `printf -v NAME FORMAT` gives NAME when the format is plain
/// text with nothing to fill in (`printf -v X /` gives `/`).
fn printf_value(words: &[(String, usize)]) -> Option<(String, String)> {
    let words: Vec<&str> = words.iter().map(|(word, _)| word.as_str()).collect();
    let (name, format) = match words.as_slice() {
        ["-v", name, format, ..] => (*name, *format),
        [glued, format, ..] => (glued.strip_prefix("-v")?, *format),
        _ => return None,
    };
    let format = format.trim_matches(['\'', '"']);
    (is_identifier(name) && !format.is_empty() && plain(format) && !format.contains(['%', '$']))
        .then(|| (name.to_owned(), format.to_owned()))
}

/// The patterns of the reading.
struct Patterns {
    assign: regex::Regex,
    assignment_word: regex::Regex,
    for_any: regex::Regex,
    one_word_loop: regex::Regex,
    read_here: regex::Regex,
    reader: regex::Regex,
}

/// `None` when one does not build: the line is then not read for values.
fn patterns() -> Option<&'static Patterns> {
    static PATTERNS: std::sync::OnceLock<Option<Patterns>> = std::sync::OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            Some(Patterns {
                assign: regex::Regex::new(
                    r#"(?:^|[\s;&|({'"])((?:export|local|readonly|declare|typeset)\s+(?:-[A-Za-z]+\s+)*)?([A-Za-z_][A-Za-z0-9_]*)(\+?)="#,
                )
                .ok()?,
                assignment_word: regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*\+?=").ok()?,
                for_any: regex::Regex::new(
                    r#"(?:^|[\s;&|('"])for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b"#,
                )
                .ok()?,
                one_word_loop: regex::Regex::new(
                    r#"(?:^|[\s;&|('"])for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^\s;&|()]+)\s*(?:;|\n)\s*do\b"#,
                )
                .ok()?,
                read_here: regex::Regex::new(
                    r#"(?:^|[\s;&|('"])read\s+(?:-r\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*<<<\s*('[^']*'|"[^"`\\]*"|[^\s;&|()`'"\\]+)"#,
                )
                .ok()?,
                reader: regex::Regex::new(
                    r#"(?:^|[;&|({\n'"!]|\b(?:then|do|else|elif|if|while|until|time)\b)[ \t]*(unset|read|mapfile|readarray|getopts|printf)\b"#,
                )
                .ok()?,
            })
        })
        .as_ref()
}

/// Whether the command written from `start` to `end` may not run, or runs
/// where what it does to a name does not reach the rest of the line: after
/// `&&` or `||`, in a pipeline (each part a subshell in bash), or inside an
/// `if`, a loop, a `case` or a `{ }` group still open (a function body
/// among them). Read on the words outside single quotes; a mistake only
/// keeps a value as a candidate, which can only raise a verdict.
fn runs_only_maybe(text: &str, depths: &[i32], start: usize, end: usize) -> bool {
    let before = before_continuations(&text[..start]);
    if before.ends_with("&&") || before.ends_with("||") || before.ends_with('|') {
        return true;
    }
    let after = after_continuations(&text[end.min(text.len())..]);
    if after.starts_with('|') || after.starts_with("&&") || after.starts_with("||") {
        return true;
    }
    depths.get(start).is_some_and(|depth| *depth > 0)
}

/// How the command written from `start` is joined to the commands before it
/// in its list.
#[derive(Clone, Copy, PartialEq)]
enum JoinedBy {
    /// It starts its list: it runs (`D=build && make`, `D=build || true`).
    Nothing,
    /// `&&`: it runs once the commands before it succeeded, and so does
    /// every command joined after it by `&&` alone.
    And,
    /// `||`, or a pipe (`|`, `|&`): a command after its own may run without
    /// it (`a || D=build && rm` runs `rm` when `a` succeeds), and a part of
    /// a pipeline is a subshell in bash, whose values end with it.
    OrPipe,
}

fn joined_by(text: &str, start: usize) -> JoinedBy {
    let before = before_continuations(&text[..start]);
    if before.ends_with("&&") {
        JoinedBy::And
    } else if before.ends_with('|') || before.ends_with("|&") {
        JoinedBy::OrPipe
    } else {
        JoinedBy::Nothing
    }
}

/// `text` without the blanks and line continuations at its end: a
/// backslash before a newline (an odd run of them, the last one not
/// escaped) joins the two lines into one command, so `test -d x && \` and
/// the assignment on the next line are one `&&` list.
fn before_continuations(text: &str) -> &str {
    let mut rest = text.trim_end_matches([' ', '\t']);
    while let Some(line) = rest
        .strip_suffix('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
    {
        let backslashes = line.len() - line.trim_end_matches('\\').len();
        if backslashes % 2 == 0 {
            break;
        }
        rest = line[..line.len() - 1].trim_end_matches([' ', '\t']);
    }
    rest.trim_end()
}

/// `text` without the blanks and line continuations at its start
/// ([`before_continuations`]): `D=build \`, newline, `| cat` is one
/// pipeline.
fn after_continuations(text: &str) -> &str {
    let mut rest = text.trim_start_matches([' ', '\t']);
    while let Some(line) = rest
        .strip_prefix("\\\n")
        .or_else(|| rest.strip_prefix("\\\r\n"))
    {
        rest = line.trim_start_matches([' ', '\t']);
    }
    rest.trim_start()
}

/// Whether the byte at `at` ends a command: a separator ([`separates`]) or
/// the first `&` of a `&&` no backslash escapes.
fn ends_a_command(b: &[u8], at: usize) -> bool {
    separates(b, at)
        || (b[at] == b'&'
            && b.get(at + 1) == Some(&b'&')
            && (at == 0 || b[at - 1] != b'&')
            && b[..at].iter().rev().take_while(|c| **c == b'\\').count() % 2 == 0)
}

/// Whether the byte at `at` ends a list of commands joined by `&&` and
/// `||`: a separator ([`separates`]) that is not a pipe.
fn ends_a_list(b: &[u8], at: usize) -> bool {
    b[at] != b'|' && separates(b, at)
}

/// Whether the byte at `at` ends a command of its list: a `;`, a newline, a
/// `|` (a pipe or `||`) or a lone `&`. Not `&&`, and not the `&` of a
/// redirection (`>&2`, `2>&1`, `&>`); not one a backslash escapes.
fn separates(b: &[u8], at: usize) -> bool {
    let ends = match b[at] {
        b';' | b'\n' | b'|' => true,
        b'&' => {
            let before = at.checked_sub(1).map(|i| b[i]);
            let after = b.get(at + 1).copied();
            !matches!(before, Some(b'&' | b'>' | b'<' | b'|'))
                && !matches!(after, Some(b'&' | b'>'))
        }
        _ => false,
    };
    ends && b[..at].iter().rev().take_while(|c| **c == b'\\').count() % 2 == 0
}

/// For each byte, where the next byte `ends` says ends something
/// ([`separates`], [`ends_a_command`], [`ends_a_list`]) stands in the quote
/// or paren the byte is in, or where that quote or paren closes. Read from
/// the end once: linear in the length of the line.
fn next_ends(text: &str, layout: &Layout, ends: fn(&[u8], usize) -> bool) -> Vec<usize> {
    let b = text.as_bytes();
    let n = b.len();
    let mut next: Vec<usize> = layout
        .frame_close
        .iter()
        .map(|close| (*close).min(n))
        .collect();
    let mut out = vec![n; n];
    for at in (0..n).rev() {
        let frame = layout.frame.get(at).copied().unwrap_or(0) as usize;
        if ends(b, at) {
            if let Some(slot) = next.get_mut(frame) {
                *slot = at;
            }
        }
        out[at] = next.get(frame).copied().unwrap_or(n);
    }
    out
}

/// The branches of the blocks of the line, each from where it opens to
/// where it closes: an `if` up to its `elif`, `else` or `fi`, and each of
/// those up to the next; a loop body; a `case` up to each `;;` and its
/// `esac`; a `{ }` group. Read on the words outside single quotes, as
/// [`block_depths`] reads them. And for each byte, the innermost branch it
/// is in: `0` for none, or its index and one.
fn branches(text: &str, layout: &Layout) -> (Vec<(usize, usize)>, Vec<u32>) {
    let b = text.as_bytes();
    let n = b.len();
    let mut list: Vec<(usize, usize)> = Vec::new();
    let mut of = vec![0u32; n];
    let mut open: Vec<(&'static str, usize)> = Vec::new();
    let mut word_start = None;
    let mut at = 0;
    let begin = |list: &mut Vec<(usize, usize)>,
                 open: &mut Vec<(&'static str, usize)>,
                 kind: &'static str,
                 from: usize| {
        list.push((from, n));
        open.push((kind, list.len() - 1));
    };
    while at <= n {
        let single = layout.single.get(at).copied().unwrap_or(false);
        let ends = at == n || b" \t\n;&|()".contains(&b[at]) || single;
        if ends {
            if let Some(from) = word_start.take() {
                match &text[from..at] {
                    "if" => begin(&mut list, &mut open, "if", at),
                    "do" => begin(&mut list, &mut open, "do", at),
                    "case" => begin(&mut list, &mut open, "case", at),
                    "{" => begin(&mut list, &mut open, "{", at),
                    "elif" | "else" if open.last().is_some_and(|(kind, _)| *kind == "if") => {
                        if let Some((_, index)) = open.pop() {
                            list[index].1 = from;
                        }
                        begin(&mut list, &mut open, "if", at);
                    }
                    word @ ("fi" | "done" | "esac" | "}") => {
                        let opener = match word {
                            "fi" => "if",
                            "done" => "do",
                            "esac" => "case",
                            _ => "{",
                        };
                        if let Some(index) = open.iter().rposition(|(kind, _)| *kind == opener) {
                            for (_, closed) in open.drain(index..) {
                                list[closed].1 = from;
                            }
                        }
                    }
                    _ => {}
                }
            }
            // `;;` (and `;&`, `;;&`) ends a branch of a `case`.
            if at + 1 < n
                && !single
                && b[at] == b';'
                && matches!(b[at + 1], b';' | b'&')
                && open.last().is_some_and(|(kind, _)| *kind == "case")
            {
                if let Some((_, index)) = open.pop() {
                    list[index].1 = at;
                }
                let past = at + 2 + usize::from(b.get(at + 2) == Some(&b'&'));
                begin(&mut list, &mut open, "case", past.min(n));
                for slot in of.iter_mut().take(past.min(n)).skip(at) {
                    *slot = u32::try_from(list.len()).unwrap_or(u32::MAX);
                }
                at = past;
                continue;
            }
        } else if word_start.is_none() {
            word_start = Some(at);
        }
        if at < n {
            of[at] = open
                .last()
                .map_or(0, |(_, index)| u32::try_from(index + 1).unwrap_or(u32::MAX));
        }
        at += 1;
    }
    (list, of)
}

/// How many `if`, loop bodies, `case` and `{ }` groups are open at each
/// byte, counting the words outside single quotes.
fn block_depths(text: &str, layout: &Layout) -> Vec<i32> {
    let b = text.as_bytes();
    let mut depths = vec![0i32; b.len() + 1];
    let mut depth: i32 = 0;
    let mut word_start = None;
    for at in 0..=b.len() {
        let ends = at == b.len()
            || b" \t\n;&|()".contains(&b[at])
            || layout.single.get(at).copied().unwrap_or(false);
        if ends {
            if let Some(from) = word_start.take() {
                match &text[from..at] {
                    "if" | "do" | "case" | "{" => depth += 1,
                    "fi" | "done" | "esac" | "}" => depth -= 1,
                    _ => {}
                }
            }
        } else if word_start.is_none() {
            word_start = Some(at);
        }
        depths[at] = depth;
    }
    depths
}

/// Where the bodies of the loops of the line are written: from past each
/// `do` to its `done`, read on the words outside single quotes. At most
/// [`LOOK_BACK`].
fn loop_bodies(text: &str, layout: &Layout) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut open: Vec<(&str, usize)> = Vec::new();
    let mut bodies = Vec::new();
    let mut word_start = None;
    for at in 0..=b.len() {
        let ends = at == b.len()
            || b" \t\n;&|()".contains(&b[at])
            || layout.single.get(at).copied().unwrap_or(false);
        if !ends {
            if word_start.is_none() {
                word_start = Some(at);
            }
            continue;
        }
        let Some(from) = word_start.take() else {
            continue;
        };
        match &text[from..at] {
            "do" => open.push(("do", at)),
            "if" => open.push(("if", at)),
            "case" => open.push(("case", at)),
            "{" => open.push(("{", at)),
            word @ ("done" | "fi" | "esac" | "}") => {
                let opener = match word {
                    "done" => "do",
                    "fi" => "if",
                    "esac" => "case",
                    _ => "{",
                };
                if let Some(index) = open.iter().rposition(|(kind, _)| *kind == opener) {
                    let (_, start) = open[index];
                    open.truncate(index);
                    if opener == "do" && bodies.len() < LOOK_BACK {
                        bodies.push((start, from));
                    }
                }
            }
            _ => {}
        }
    }
    bodies
}

/// Where the bodies of the functions the line defines are written
/// (`f(){ ...; }`, `function f { ...; }`): a name used there takes the value
/// it has where the function is called, which may be any the line gives.
fn function_bodies(text: &str, layout: &Layout) -> Vec<(usize, usize)> {
    static HEAD: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    let Some(head) = HEAD
        .get_or_init(|| {
            regex::Regex::new(
                r"(?:^|[\s;&|(])(?:function\s+[A-Za-z_][A-Za-z0-9_:.-]*\s*(?:\(\s*\))?|[A-Za-z_][A-Za-z0-9_:.-]*\s*\(\s*\))\s*\{",
            )
            .ok()
        })
        .as_ref()
    else {
        return Vec::new();
    };
    let b = text.as_bytes();
    let mut bodies = Vec::new();
    for found in head.find_iter(text) {
        let open = found.end();
        let mut depth = 1usize;
        let mut at = open;
        while at < b.len() && depth > 0 {
            if !layout.single.get(at).copied().unwrap_or(false) {
                match b[at] {
                    b'{' if at == 0 || b[at - 1] != b'$' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
            }
            at += 1;
        }
        bodies.push((open, at));
        if bodies.len() >= LOOK_BACK {
            break;
        }
    }
    bodies
}

/// Everything the line does to its names, sorted by where it takes effect.
fn events_of(text: &str, layout: &Layout, patterns: &Patterns) -> Vec<(String, Event)> {
    let b = text.as_bytes();
    let n = b.len();
    let until_of = |at: usize| {
        let scope = layout.scope.get(at).copied().unwrap_or(0) as usize;
        layout.close.get(scope).copied().unwrap_or(n)
    };
    let depths = block_depths(text, layout);
    // Read once, and only for a line that sets a name.
    let separators = std::cell::OnceCell::new();
    let commands = std::cell::OnceCell::new();
    let lists = std::cell::OnceCell::new();
    let blocks = std::cell::OnceCell::new();
    let next_at =
        |cell: &std::cell::OnceCell<Vec<usize>>, ends: fn(&[u8], usize) -> bool, at: usize| {
            cell.get_or_init(|| next_ends(text, layout, ends))
                .get(at)
                .copied()
                .unwrap_or(n)
        };
    // Whether the line holds a pipe or an `&` at all: read once here, not
    // once per assignment, which made reading a long line cost the square
    // of its length.
    let has_pipe = text.contains('|');
    let has_amp = text.contains('&');
    // Where a value set by the command written from `start`, the name at
    // `head`, surely holds ([`Condition`]).
    let condition_of = |start: usize, head: usize| {
        let frame = layout.frame.get(head).copied();
        // Whether the end found at `at` is one of the frame `head` is in,
        // not the place past its closing quote or paren.
        let in_frame = |at: usize| at < n && layout.frame.get(at).copied() == frame;
        let own_end = || next_at(&commands, ends_a_command, head);
        // A pipe after its own command: a part of a pipeline.
        let piped = has_pipe && {
            let end = own_end();
            in_frame(end) && b[end] == b'|' && b.get(end + 1) != Some(&b'|')
        };
        let joined_until = match joined_by(text, start) {
            _ if piped => Some(own_end()),
            JoinedBy::OrPipe => Some(own_end()),
            JoinedBy::And => Some(next_at(&separators, separates, head)),
            JoinedBy::Nothing => None,
        };
        // A list ended by a lone `&` runs in the background, a subshell:
        // nothing it sets holds past that `&` (`D=build & rm -rf "$D/"`).
        let background = if has_amp {
            let end = next_at(&lists, ends_a_list, head);
            (in_frame(end) && b[end] == b'&').then_some(end)
        } else {
            None
        };
        let joined_until = match (joined_until, background) {
            (Some(joined), Some(background)) => Some(joined.min(background)),
            (joined, background) => joined.or(background),
        };
        let (list, of) = blocks.get_or_init(|| branches(text, layout));
        let branch = of
            .get(head)
            .and_then(|id| id.checked_sub(1))
            .and_then(|index| list.get(index as usize))
            .copied();
        (joined_until.is_some() || branch.is_some()).then_some(Condition {
            joined_until,
            branch,
        })
    };
    let mut events: Vec<(String, Event)> = Vec::new();
    // The end of the last command a value in front of it was found for:
    // values in a row in front of one command share it.
    let mut command_end: Option<(u32, usize, usize)> = None;
    // Where the last assignment ends and its condition: one written right
    // after it, with only blanks between, is set by the same command
    // (`false && A=1 B=2`).
    let mut last_set: Option<(usize, Option<Condition>)> = None;
    let mut from = 0;
    while let Some(found) = patterns.assign.captures_at(text, from) {
        let (Some(whole), Some(name)) = (found.get(0), found.get(2)) else {
            break;
        };
        let setter = found.get(1).is_some();
        let append = found.get(3).is_some_and(|plus| !plus.as_str().is_empty());
        // The value ends where the quote or paren the assignment is in ends.
        let frame_end = layout
            .frame
            .get(name.start())
            .and_then(|number| layout.frame_close.get(*number as usize))
            .map_or(n, |close| {
                if *close < n {
                    close.saturating_sub(1)
                } else {
                    n
                }
            })
            .max(whole.end());
        let rest = &text[whole.end()..frame_end];
        let (value, taken) = printed_literal_value(rest)
            .map(|(value, taken)| (Some(value), taken))
            .unwrap_or_else(|| assigned_value(rest));
        let head = name.start();
        let end = whole.end() + taken;
        from = end;
        let until = until_of(head);
        // A value in front of a command: what follows it on the same
        // command, past other such values, is a word, not the end.
        let mut prefix_until = None;
        if !setter {
            let mut k = end;
            loop {
                while k < n && matches!(b[k], b' ' | b'\t') {
                    k += 1;
                }
                if k >= n || b";&|)\n}#".contains(&b[k]) || k + 1 >= until {
                    break;
                }
                if (matches!(b[k], b'\'' | b'"') && until == k + 1)
                    || (b[k] == b'\\' && until == k + 2)
                {
                    break;
                }
                if k == end {
                    // Glued to the value: more of the same word.
                    break;
                }
                if let Some(word) = patterns.assignment_word.find(&text[k..]) {
                    let (_, skipped) = assigned_value(&text[k + word.end()..]);
                    k += word.end() + skipped;
                    continue;
                }
                let scope = layout.scope.get(head).copied().unwrap_or(0);
                let stop = match command_end {
                    Some((cached, start, stop))
                        if cached == scope && start <= end && end <= stop =>
                    {
                        stop
                    }
                    _ => {
                        let stop = (end..until.min(n))
                            .find(|&q| layout.scope[q] == scope && b";&|\n".contains(&b[q]))
                            .unwrap_or(until);
                        command_end = Some((scope, end, stop));
                        stop
                    }
                };
                prefix_until = Some(stop);
                break;
            }
        }
        let plain = value.as_deref().is_none_or(plain);
        // `declare -n R=X` makes R another name for X, read where R is
        // used: not a value the line shows here.
        let nameref = found.get(1).is_some_and(|setter| {
            setter
                .as_str()
                .split_whitespace()
                .any(|flag| flag.starts_with('-') && flag.contains('n'))
        });
        let value = if nameref { None } else { value };
        let effect = match value {
            Some(value) if append => Effect::Append(value),
            Some(value) => Effect::Value(value),
            None => Effect::Unknown,
        };
        // Where a value set under a condition surely holds ([`Condition`]).
        // One in front of a command holds only for that command, as
        // `prefix_until` reads it; one beside another the same command
        // sets shares its condition.
        let start = found.get(1).map_or(head, |setter| setter.start());
        let condition = match last_set {
            _ if prefix_until.is_some() => None,
            Some((last_end, condition))
                if last_end < start
                    && text[last_end..start]
                        .bytes()
                        .all(|c| matches!(c, b' ' | b'\t')) =>
            {
                condition
            }
            _ => condition_of(start, head),
        };
        last_set = Some((end, condition));
        events.push((
            name.as_str().to_owned(),
            Event {
                head,
                from: end,
                until,
                prefix_until,
                effect,
                resolved: None,
                plain,
                maybe: false,
                condition,
            },
        ));
    }
    let simple = |name: &str, head: usize, from: usize, effect: Effect| {
        let plain = match &effect {
            Effect::Value(value) | Effect::Append(value) => plain(value),
            Effect::Unknown => true,
        };
        (
            name.to_owned(),
            Event {
                head,
                from,
                until: until_of(head),
                prefix_until: None,
                effect,
                resolved: None,
                plain,
                maybe: false,
                condition: None,
            },
        )
    };
    for found in patterns.for_any.captures_iter(text) {
        if let (Some(whole), Some(name)) = (found.get(0), found.get(1)) {
            events.push(simple(
                name.as_str(),
                name.start(),
                whole.end(),
                Effect::Unknown,
            ));
        }
    }
    for found in patterns.one_word_loop.captures_iter(text) {
        if let (Some(whole), Some(name), Some(word)) = (found.get(0), found.get(1), found.get(2)) {
            let word = word.as_str().trim_matches(['\'', '"']);
            if !word.contains(['$', '`', '*', '?', '[']) {
                events.push(simple(
                    name.as_str(),
                    name.start(),
                    whole.end(),
                    Effect::Value(word.to_owned()),
                ));
            }
        }
    }
    for found in patterns.reader.captures_iter(text) {
        let Some(builtin) = found.get(1) else {
            continue;
        };
        let words = words_from(text, builtin.end());
        let end = words.last().map_or(builtin.end(), |(_, end)| *end);
        // A value read from input is unknown: it never puts out a known
        // one, wherever it stands. Only `unset` that surely runs takes a
        // value away.
        let maybe =
            builtin.as_str() != "unset" || runs_only_maybe(text, &depths, builtin.start(), end);
        let shown = if builtin.as_str() == "printf" {
            printf_value(&words)
        } else {
            None
        };
        for name in names_taken(builtin.as_str(), &words) {
            let effect = match &shown {
                Some((given, value)) if *given == name => Effect::Value(value.clone()),
                _ => Effect::Unknown,
            };
            let shows = matches!(effect, Effect::Value(_));
            let mut event = simple(&name, builtin.start(), end, effect);
            event.1.maybe = maybe;
            if shows {
                event.1.condition = condition_of(builtin.start(), builtin.start());
            }
            events.push(event);
        }
    }
    for found in patterns.read_here.captures_iter(text) {
        if let (Some(whole), Some(name), Some(word)) = (found.get(0), found.get(1), found.get(2)) {
            // The word is expanded before `read` runs: `read X <<< "$X"`
            // leaves X as it was.
            let written = word.as_str();
            let word = written.trim_matches(['\'', '"']).to_owned();
            let effect = if written.starts_with('\'') && word.contains('$') {
                Effect::Unknown
            } else {
                Effect::Value(word)
            };
            let maybe = runs_only_maybe(text, &depths, name.start(), whole.end());
            let read = whole
                .as_str()
                .find("read")
                .map_or(name.start(), |at| whole.start() + at);
            let mut event = simple(name.as_str(), name.start(), whole.end(), effect);
            event.1.maybe = maybe;
            event.1.condition = condition_of(read, read);
            events.push(event);
        }
    }
    events.sort_by_key(|(_, event)| event.from);
    events
}

/// The events of each name, and the reading of names against them.
struct Values {
    events: Vec<Event>,
    by_name: HashMap<String, Vec<usize>>,
    limit: usize,
    /// Set once a use reads a value that is not plain.
    unplain_read: std::cell::Cell<bool>,
    /// The bodies of the functions the line defines ([`function_bodies`]).
    bodies: Vec<(usize, usize)>,
    /// The bodies of the loops of the line ([`loop_bodies`]).
    loops: Vec<(usize, usize)>,
    /// Set for the reading that takes, where a loop gives the name a value
    /// later in its body, that value first.
    prefer_late: std::cell::Cell<bool>,
    /// Set for the reading that passes over a value set under a condition
    /// where a use may run without it ([`Condition::misses`]): the value
    /// before it, or the name as written, is in effect there.
    pass_conditions: std::cell::Cell<bool>,
    /// Set once that reading passed over one.
    passed_over: std::cell::Cell<bool>,
}

impl Values {
    /// The value of `name` at `at`: the one in effect there or, inside a
    /// function body, any the line gives the name.
    fn lookup(&self, name: &str, at: usize) -> Option<String> {
        let late = self.later_in_loop(name, at);
        if late.is_some() && self.prefer_late.get() {
            return late;
        }
        let found = self.lookup_in_order(name, at).or(late);
        if found.is_some()
            || !self
                .bodies
                .iter()
                .any(|(open, close)| *open <= at && at < *close)
        {
            return found;
        }
        // In a function body: the value where the function is called,
        // which may be any the line gives the name (`f(){ rm -rf $X; }; X=/ f`).
        let list = self.by_name.get(name)?;
        for &index in list.iter().rev().take(LOOK_BACK) {
            let event = &self.events[index];
            if let Some(value) = &event.resolved {
                if !event.plain {
                    self.unplain_read.set(true);
                }
                return Some(value.clone());
            }
        }
        None
    }

    /// A value a loop around `at` gives `name` later in its body: the next
    /// time round, the use reads it (`for i in 1 2; do rm -rf $X; X=/;
    /// done` removes `/` the second time).
    fn later_in_loop(&self, name: &str, at: usize) -> Option<String> {
        let close = self
            .loops
            .iter()
            .filter(|(open, close)| *open <= at && at < *close)
            .map(|(_, close)| *close)
            .max()?;
        let list = self.by_name.get(name)?;
        for &index in list.iter().rev().take(LOOK_BACK) {
            let event = &self.events[index];
            if event.from <= at || event.head >= close {
                continue;
            }
            if let Some(value) = &event.resolved {
                if !event.plain {
                    self.unplain_read.set(true);
                }
                return Some(value.clone());
            }
        }
        None
    }

    /// The value of `name` in effect at `at`, reading the events before it
    /// in the scopes still open there. A value taken away only maybe
    /// (`if c; then unset X; fi`) leaves the one before it in effect: an
    /// unknown value never puts out a known one.
    fn lookup_in_order(&self, name: &str, at: usize) -> Option<String> {
        let list = self.by_name.get(name)?;
        let before = list.partition_point(|&index| self.events[index].from <= at);
        for &index in list[..before].iter().rev().take(LOOK_BACK) {
            let event = &self.events[index];
            if at >= event.until {
                continue;
            }
            // A value set in front of a command holds for what that command
            // hands on unexpanded. Its own `$X` the shell expands before the
            // value holds, to a value from outside the line the text does not
            // show: the value in front stays a candidate there (`X=/ rm -rf
            // $X` is held as main holds it; an unknown value never puts out
            // a known one).
            if let Some(stop) = event.prefix_until {
                if at >= stop {
                    continue;
                }
            }
            if self.pass_conditions.get()
                && event.resolved.is_some()
                && event
                    .condition
                    .is_some_and(|condition| condition.misses(at))
            {
                self.passed_over.set(true);
                continue;
            }
            if event.maybe && event.resolved.is_none() {
                continue;
            }
            if event.resolved.is_some() && !event.plain {
                self.unplain_read.set(true);
            }
            return event.resolved.clone();
        }
        None
    }

    /// Works out every value with its own names read, in the order they take
    /// effect: a value's names are read where it is assigned, against the
    /// values already worked out. `false` when all of them together pass
    /// four times the limit.
    fn resolve(&mut self, names: &[String], moves: &[(usize, Folder)]) -> bool {
        for event in &mut self.events {
            event.resolved = None;
        }
        let mut budget = self.limit.saturating_mul(4);
        for (index, name) in names.iter().enumerate() {
            let head = self.events[index].head;
            let place = move |_: usize| head;
            let resolved = match &self.events[index].effect {
                Effect::Unknown => None,
                Effect::Value(raw) => match self.expand(raw, &place) {
                    Some((read, _)) => Some(below_working_directory(read, folder_at(moves, head))),
                    None => return false,
                },
                Effect::Append(raw) => match self.lookup(name, head) {
                    None => None,
                    Some(mut before) => match self.expand(raw, &place) {
                        Some((read, _)) => {
                            before.push_str(&read);
                            Some(before)
                        }
                        None => return false,
                    },
                },
            };
            if let Some(value) = &resolved {
                match budget.checked_sub(value.len()) {
                    Some(left) => budget = left,
                    None => return false,
                }
            }
            self.events[index].resolved = resolved;
        }
        true
    }

    /// `text` with every name in it read, each at the place `place` gives
    /// for its offset, and whether anything was read; `None` past the limit.
    fn expand(&self, text: &str, place: &dyn Fn(usize) -> usize) -> Option<(String, bool)> {
        let name_end = |text: &str| {
            text.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count()
        };
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        let mut offset = 0;
        while let Some(found) = text[offset..].find('$') {
            let at = offset + found;
            out.push_str(&text[offset..at]);
            let after = &text[at + 1..];
            let spot = place(at);
            let mut read = None;
            if let Some(braced) = after.strip_prefix('{') {
                let end = name_end(braced);
                if end > 0 {
                    let held = self.lookup(&braced[..end], spot);
                    if braced[end..].starts_with('}') {
                        read = held.map(|value| (value, end + 2));
                    } else {
                        // An operation on the value (`${F%.pub}`) is worked
                        // out as the shell works it out.
                        read = held
                            .and_then(|value| parameter_operation(&value, &braced[end..]))
                            .map(|(value, used)| (value, 1 + end + used));
                    }
                }
            } else {
                let end = name_end(after);
                if end > 0 && !after.as_bytes()[0].is_ascii_digit() {
                    read = self.lookup(&after[..end], spot).map(|value| (value, end));
                }
            }
            match read {
                Some((value, taken)) => {
                    // `\$X` hands `$X` on to the next shell: read, it hands
                    // the value on, without the backslash.
                    if at > 0 && text.as_bytes()[at - 1] == b'\\' {
                        out.pop();
                    }
                    out.push_str(&value);
                    changed = true;
                    offset = at + 1 + taken;
                }
                None => {
                    out.push('$');
                    offset = at + 1;
                }
            }
            if out.len() > self.limit {
                return None;
            }
        }
        out.push_str(&text[offset..]);
        Some((out, changed))
    }
}

/// Where the line stands at a byte, as far as `$PWD` goes: where it
/// started (no `cd` before), a folder a `cd` spells out, or a place the
/// text does not settle (`cd $(echo /)`, `cd -`, a bare `cd`).
#[derive(Clone)]
enum Folder {
    Start,
    Known(String),
    Unknown,
}

/// Every `cd`, `pushd` and `popd` of the line: where it ends and the
/// folder it moves to, in order. Read once per line.
fn folder_moves(text: &str) -> Vec<(usize, Folder)> {
    static CD: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    let Some(cd) = CD
        .get_or_init(|| {
            regex::Regex::new(r"(?:^|[\s;&|({])(?:cd|pushd|popd)\b[ \t]*([^\s;&|()]*)").ok()
        })
        .as_ref()
    else {
        return vec![(0, Folder::Unknown)];
    };
    cd.captures_iter(text)
        .filter_map(|found| {
            let whole = found.get(0)?;
            let target = found.get(1).map_or("", |m| m.as_str());
            let target = target.trim_matches(['\'', '"']);
            let folder = if whole.as_str().contains("popd")
                || target.is_empty()
                || target.starts_with(['-', '~'])
                || target.contains(['$', '`', '*', '?', '[', '\\'])
            {
                Folder::Unknown
            } else {
                Folder::Known(target.trim_end_matches('/').to_owned())
            };
            Some((whole.end(), folder))
        })
        .collect()
}

/// The folder the last move of [`folder_moves`] before `at` goes to.
fn folder_at(moves: &[(usize, Folder)], at: usize) -> Folder {
    let before = moves.partition_point(|(end, _)| *end <= at);
    match before.checked_sub(1) {
        Some(last) => moves[last].1.clone(),
        None => Folder::Start,
    }
}

/// A value under the working directory (`$PWD/build`) read against where
/// the line stands where it is assigned: with no `cd` before it, the
/// relative path it is (`./build`), which the rules read against the place
/// the line is at (item 7 of the review of #364: `D=$PWD/build; rm -rf $D`
/// stays the person's); after a `cd` the line spells out, under that folder
/// (`cd /; D=$PWD/etc` is `/etc`); after one it does not, as written. Only
/// a path below it, with no `..` and nothing else left to read; `$PWD`
/// itself stays as written.
fn below_working_directory(value: String, folder: Folder) -> String {
    let rest = value
        .strip_prefix("$PWD/")
        .or_else(|| value.strip_prefix("${PWD}/"));
    match rest {
        Some(rest)
            if !rest.is_empty()
                && !rest.contains('$')
                && !rest.split('/').any(|part| part == "..") =>
        {
            match folder {
                Folder::Start => format!("./{rest}"),
                Folder::Known(folder) if folder.is_empty() => format!("/{rest}"),
                Folder::Known(folder) if folder.starts_with('/') => format!("{folder}/{rest}"),
                Folder::Known(folder) => format!("./{folder}/{rest}"),
                Folder::Unknown => value,
            }
        }
        _ => value,
    }
}

/// `content` with every `$PWD/<path>` and `${PWD}/<path>` read against the
/// folder the line stands in where it is written ([`folder_moves`]), as
/// [`below_working_directory`] reads a value: with no `cd` before it, the
/// relative path it is (`rm -rf $PWD/build` removes `./build`); after a
/// `cd` the line spells out, under that folder (`cd /; rm -rf $PWD/etc`
/// removes `/etc`); after one it does not, as written. A path with `..`
/// or an expansion in it stays as written, and so does the whole text when
/// it gives `PWD` a value of its own (`PWD=/ ...`, `export PWD=...`).
///
/// Measured 2026-11-21: `rm -rf $PWD/build` was refused as a removal of
/// an unexpanded variable, where `rm -rf ./build` is allowed.
pub(crate) fn with_working_directory_named(content: &str) -> std::borrow::Cow<'_, str> {
    static PWD_PATH: std::sync::OnceLock<Option<regex::Regex>> = std::sync::OnceLock::new();
    if !content.contains("PWD") {
        return std::borrow::Cow::Borrowed(content);
    }
    let Some(pwd_path) = PWD_PATH
        .get_or_init(|| regex::Regex::new(r#"\$(?:\{PWD\}|PWD\b)/([^\s;&|()<>"'`]*)"#).ok())
        .as_ref()
    else {
        return std::borrow::Cow::Borrowed(content);
    };
    let moves = folder_moves(content);
    let mut out = String::with_capacity(content.len());
    let mut offset = 0;
    for found in pwd_path.captures_iter(content) {
        let (Some(whole), Some(rest)) = (found.get(0), found.get(1)) else {
            continue;
        };
        let read = below_working_directory(
            format!("$PWD/{}", rest.as_str()),
            folder_at(&moves, whole.start()),
        );
        if read.starts_with('$') {
            continue;
        }
        out.push_str(&content[offset..whole.start()]);
        out.push_str(&read);
        offset = whole.end();
    }
    out.push_str(&content[offset..]);
    // A value the line gives `PWD` itself is not the folder it stands in.
    if offset == 0 || out.contains("PWD") {
        return std::borrow::Cow::Borrowed(content);
    }
    std::borrow::Cow::Owned(out)
}

/// The line with every `$NAME` of a name it sets replaced by the value in
/// effect where it is used, when that changes it ([`values_in_effect`]):
/// the readings alone, for a caller that only adds what they find to what
/// the line as written gives.
pub(crate) fn readings_in_effect(content: &str) -> Vec<String> {
    values_in_effect(content).readings
}

/// What [`values_in_effect`] read of a line.
pub(crate) struct InEffect {
    /// Each reading of the line with the values in effect read in.
    pub(crate) readings: Vec<String>,
    /// Whether every reading was worked out to its end. `false` when one
    /// grew past the limit: the readings worked out still stand, but a
    /// value that may be in effect was not read, so a caller that lets a
    /// line through on what its readings show may not: behind values that
    /// grow past the limit only where a value set under a condition is
    /// passed over, `D=$HOME; false && D=build; rm -rf "$D/"` keeps the
    /// `build` reading alone.
    pub(crate) settled: bool,
}

/// The line with every `$NAME` of a name it sets replaced by the value in
/// effect where it is used, when that changes it. One reading with every
/// value set where the line sets it; where a loop gives a name a value
/// later in its body, one more with that value; where the line sets a
/// value under a condition ([`Condition`]), the same again with that value
/// passed over where a use may run without it, which leaves the value
/// before it in effect, or the name as written (`D=$HOME; false && D=build;
/// rm -rf "$D/"` is read as removing `$HOME/` too): every value that may be
/// in effect is read, at most four readings, and no reading when nothing
/// is read in.
///
/// A reading whose values grow past eight times the line and a floor, as
/// in [`crate::threats::assignment_readings`], is left out and the line is
/// not settled: thirty values that each name the next twice are a gigabyte
/// otherwise. The others are kept: passing over a value set under a
/// condition can grow a value only that reading reads (`P=<50 chars>;
/// false && P=x; Q=$P$P$P$P; ...`), and the reading with every value set
/// still shows what the line does with the rest (`X=/dev/sda; dd
/// of=$X`).
pub(crate) fn values_in_effect(content: &str) -> InEffect {
    let mut read = InEffect {
        readings: Vec::new(),
        settled: true,
    };
    if !content.contains('$') {
        return read;
    }
    let Some(patterns) = patterns() else {
        return read;
    };
    let layout = layout(content);
    let named = events_of(content, &layout, patterns);
    if named.is_empty() {
        return read;
    }
    let limit = content.len().saturating_mul(8).saturating_add(4096);
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut events = Vec::with_capacity(named.len());
    let mut names = Vec::with_capacity(named.len());
    for (index, (name, event)) in named.into_iter().enumerate() {
        by_name.entry(name.clone()).or_default().push(index);
        names.push(name);
        events.push(event);
    }
    let mut values = Values {
        events,
        by_name,
        limit,
        unplain_read: std::cell::Cell::new(false),
        bodies: function_bodies(content, &layout),
        loops: loop_bodies(content, &layout),
        prefer_late: std::cell::Cell::new(false),
        pass_conditions: std::cell::Cell::new(false),
        passed_over: std::cell::Cell::new(false),
    };
    let moves = folder_moves(content);
    let conditional = values.events.iter().any(|event| event.condition.is_some());
    // Once with every value set where the line sets it, once more, where
    // the line sets one under a condition, with each such value passed over
    // where a use may run without it: both may run, and the worse decides.
    for pass in [false, true] {
        if pass && !conditional {
            break;
        }
        values.pass_conditions.set(pass);
        // The values are worked out where each is assigned, as in the
        // reading with no loop run again.
        values.prefer_late.set(false);
        if !values.resolve(&names, &moves) {
            read.settled = false;
            continue;
        }
        // Once with the value in effect where each name is used, once more
        // with a value a loop gives the name later in its body, where there
        // is one: both may run, and the worse decides.
        for late in [false, true] {
            if late && values.loops.is_empty() {
                break;
            }
            values.prefer_late.set(late);
            values.unplain_read.set(false);
            values.passed_over.set(false);
            let Some((reading, changed)) = values.expand(content, &|at: usize| at) else {
                read.settled = false;
                continue;
            };
            // A value passed over leaves the name the one it holds from
            // outside the line where nothing before it on the line gives
            // one: then the line as written is a reading too.
            let passed_over = values.passed_over.get();
            if (changed || passed_over)
                && (reading != content || passed_over)
                && !values.unplain_read.get()
                && !read.readings.contains(&reading)
            {
                read.readings.push(reading);
            }
        }
    }
    read
}

#[cfg(test)]
mod tests {
    use super::{readings_in_effect, values_in_effect};

    fn read(line: &str) -> Option<String> {
        readings_in_effect(line).into_iter().next()
    }

    #[test]
    fn the_value_in_effect_where_the_name_is_used() {
        assert_eq!(
            read("X=/; rm -rf $X; X=build").as_deref(),
            Some("X=/; rm -rf /; X=build")
        );
        assert_eq!(read("rm -rf $X; X=/"), None);
        assert_eq!(read("X=/; unset X; rm -rf $X"), None);
        assert_eq!(
            read("X=/; read X <<< build; rm -rf $X").as_deref(),
            Some("X=/; read X <<< build; rm -rf build")
        );
        assert_eq!(read("(X=/); rm -rf $X"), None);
        // Second review: the value in front stays a candidate for the
        // command's own words, and a value read from input never puts out a
        // known one.
        assert_eq!(read("X=/ rm -rf $X").as_deref(), Some("X=/ rm -rf /"));
        assert_eq!(
            read("X=/; read -r X; rm -rf $X").as_deref(),
            Some("X=/; read -r X; rm -rf /")
        );
        assert_eq!(
            read("X=/; unset -f X; rm -rf $X").as_deref(),
            Some("X=/; unset -f X; rm -rf /")
        );
    }

    #[test]
    fn a_line_handed_on_reads_the_values_around_it() {
        assert_eq!(
            read("X=/; sh -c 'Y=$X; rm -rf $Y'").as_deref(),
            Some("X=/; sh -c 'Y=/; rm -rf /'")
        );
        assert_eq!(
            read("X=/ sh -c 'rm -rf $X'").as_deref(),
            Some("X=/ sh -c 'rm -rf /'")
        );
        assert_eq!(read("sh -c 'X=/'; rm -rf $X"), None);
        assert_eq!(
            read("eval 'X=/'; rm -rf $X").as_deref(),
            Some("eval 'X=/'; rm -rf /")
        );
    }

    #[test]
    fn a_value_made_of_names_and_text() {
        assert_eq!(
            read("D=$HOME/x; rm -rf $D").as_deref(),
            Some("D=$HOME/x; rm -rf $HOME/x")
        );
        assert_eq!(
            read("A=/; B=${A}etc; rm -rf $B").as_deref(),
            Some("A=/; B=/etc; rm -rf /etc")
        );
        assert_eq!(
            read("X=/; X+=etc; rm -rf $X").as_deref(),
            Some("X=/; X+=etc; rm -rf /etc")
        );
    }

    #[test]
    fn a_value_that_is_not_plain_text_is_not_read_in() {
        assert_eq!(read("X='a b'; rm -rf $X"), None);
        assert_eq!(read("X='a[$(curl x)]'; echo \"$X\""), None);
        assert_eq!(read("X='$(id)'; echo $X"), None);
        assert_eq!(
            read("echo 'X=a b' > f; X=/; rm -rf $X").as_deref(),
            Some("echo 'X=a b' > f; X=/; rm -rf /")
        );
    }

    #[test]
    fn a_name_handed_on_escaped_is_read_without_the_backslash() {
        assert_eq!(
            read("X=/; sh -c \"rm -rf \\$X\"").as_deref(),
            Some("X=/; sh -c \"rm -rf /\"")
        );
    }

    #[test]
    fn a_path_under_the_working_directory_is_read_as_relative() {
        assert_eq!(
            read("D=$PWD/build; rm -rf $D").as_deref(),
            Some("D=$PWD/build; rm -rf ./build")
        );
        assert_eq!(
            read("D=$PWD; rm -rf $D").as_deref(),
            Some("D=$PWD; rm -rf $PWD")
        );
        assert_eq!(
            read("D=$PWD/../x; rm -rf $D").as_deref(),
            Some("D=$PWD/../x; rm -rf $PWD/../x")
        );
    }

    /// What the reading costs on a long line (review of #364, item 6): many
    /// names, names that refer to one another, a name used on every word, a
    /// name set in many closed subshells, a value in front of many commands.
    /// Each shape is read at two lengths, the second four times the first; a
    /// reading that costs the line's length takes four times as long, one
    /// that reads the rest again at each name sixteen times. The bound
    /// between them is eight, as in `tests/guard_check_cost.rs`; no shape is
    /// held to a time of its own. Measured here, on the reading alone: the
    /// whole `analyze_command` of the last two shapes already took some ten
    /// times as long at four times the length before this reading (8 KB).
    /// At these lengths the caps (`LOOK_BACK`, the budget of
    /// `readings_in_effect`) are not what keeps the ratio: measured
    /// 2026-11-21, the test passes without either; they bound lines past
    /// these.
    #[test]
    #[cfg_attr(
        tarpaulin,
        ignore = "a perf ratio under instrumentation measures the instrumentation"
    )]
    fn reading_costs_what_the_lines_length_costs() {
        use std::time::{Duration, Instant};
        if std::env::var_os("IW_NO_WALL_CLOCK_CEILINGS").is_some() {
            return;
        }
        const SHORT: usize = 16 * 1024;
        const TIMES: u32 = 8;
        const SHORT_FLOOR: Duration = Duration::from_millis(2);
        let numbered = |head: &str, unit: &str, tail: &str, bytes: usize| {
            let mut line = String::from(head);
            let mut count = 0usize;
            while line.len() < bytes {
                line.push_str(
                    &unit
                        .replace('@', &(count + 1).to_string())
                        .replace('#', &count.to_string()),
                );
                count += 1;
            }
            line.push_str(tail);
            line
        };
        let shapes = |bytes: usize| {
            vec![
                (
                    "many names, each from the one before",
                    numbered("X0=/a; ", "X@=$X#/b; ", "rm -rf $X0", bytes),
                ),
                (
                    "names that refer to one another",
                    numbered("", "A#=$B#; B#=$A#; ", "echo $A0 $B0", bytes),
                ),
                (
                    "one name used on every word",
                    numbered("X=/tmp/x; ls", " $X/#", "", bytes),
                ),
                (
                    "a name set in many closed subshells",
                    numbered("", "(X=#); echo $X; ", "rm -rf $X", bytes),
                ),
                (
                    "a value in front of many commands",
                    numbered("", "X=# true $X; ", "", bytes),
                ),
                (
                    "many names read and unset",
                    numbered("", "X#=/; unset X#; read Y# <<< a; ", "echo $X0 $Y0", bytes),
                ),
            ]
        };
        let fastest = |line: &str| {
            let mut best = Duration::MAX;
            for _ in 0..3 {
                let start = Instant::now();
                let _ = std::hint::black_box(readings_in_effect(line));
                best = best.min(start.elapsed());
            }
            best
        };
        let too_slow = |short: Duration, long: Duration| long > TIMES * short.max(SHORT_FLOOR);
        let mut report = Vec::new();
        let mut slow = Vec::new();
        for ((name, short_line), (_, long_line)) in shapes(SHORT).into_iter().zip(shapes(4 * SHORT))
        {
            let mut short = fastest(&short_line);
            let mut long = fastest(&long_line);
            if too_slow(short, long) {
                short = short.min(fastest(&short_line));
                long = long.min(fastest(&long_line));
            }
            report.push(format!(
                "  {:>8.2} ms  {:>8.2} ms  {name}",
                short.as_secs_f64() * 1e3,
                long.as_secs_f64() * 1e3
            ));
            if too_slow(short, long) {
                slow.push(name);
            }
        }
        assert!(
            slow.is_empty(),
            "the reading took more than {TIMES} times as long at four times the length on: {slow:?}\n{}",
            report.join("\n")
        );
        if std::env::var_os("IW_PRINT_LINE_VALUES_COST").is_some() {
            println!("{}", report.join("\n"));
        }
    }

    /// FAILS ON REVERT of a value set under a condition read as only maybe
    /// set: `false && D=build` never runs, and the one reading put `build`
    /// in place of the home folder `D` still holds.
    #[test]
    fn a_value_set_under_a_condition_leaves_the_one_before_in_effect() {
        let both = readings_in_effect("D=$HOME; false && D=build; rm -rf \"$D/\"");
        assert!(
            both.iter()
                .any(|reading| reading.ends_with("rm -rf \"build/\"")),
            "{both:?}"
        );
        assert!(
            both.iter()
                .any(|reading| reading.ends_with("rm -rf \"$HOME/\"")),
            "{both:?}"
        );
        // With no value before it, the name may hold one from outside the
        // line: the line as written is one of the readings.
        let line = "false && D=build; rm -rf \"$D/\"";
        assert!(
            readings_in_effect(line)
                .iter()
                .any(|reading| reading == line),
            "{:?}",
            readings_in_effect(line)
        );
        // A value the use is joined to by `&&` alone, or that starts its
        // list, surely ran where the use runs.
        for line in [
            "D=$HOME; cd p && D=build && rm -rf \"$D/\"",
            "D=$HOME; D=build || true; rm -rf \"$D/\"",
            "D=$HOME; if c; then D=build; rm -rf \"$D/\"; fi",
        ] {
            assert_eq!(
                readings_in_effect(line)
                    .iter()
                    .filter(|reading| reading.contains("$HOME/") || reading.contains("$D"))
                    .count(),
                0,
                "{line}: {:?}",
                readings_in_effect(line)
            );
        }
    }

    /// FAILS ON REVERT of where a value set after `||`, in a part of a
    /// pipeline or in a list run in the background stops being surely set:
    /// each use after a later `&&` (or after the `&`) read `build` alone,
    /// where bash prints `/srv/data` for `D=/srv/data; [ -d /tmp ] ||
    /// D=build && echo $D`, for `D=/srv/data; true | D=build && echo $D`
    /// and for `D=/srv/data; D=build & echo $D`.
    #[test]
    fn a_value_set_after_or_in_a_pipeline_or_in_the_background_ends_with_its_command() {
        for line in [
            "D=/srv/data; [ -d build ] || D=build && rm -rf \"$D/\"",
            "D=/srv/data; a && b || D=build && rm -rf \"$D/\"",
            "D=/srv/data; true | D=build && rm -rf \"$D/\"",
            "D=/srv/data; true |& D=build && rm -rf \"$D/\"",
            "D=/srv/data; D=build & rm -rf \"$D/\"",
            "D=/srv/data; D=build && true & rm -rf \"$D/\"",
        ] {
            let readings = readings_in_effect(line);
            assert!(
                readings
                    .iter()
                    .any(|reading| reading.ends_with("rm -rf \"/srv/data/\"")),
                "{line}: {readings:?}"
            );
        }
        // With no value before it, the name may hold one from outside the
        // line: the line as written is one of the readings.
        for line in [
            "true | D=build && rm -rf \"$D/\"",
            "a || D=build && rm -rf \"$D/\"",
            "D=build & rm -rf \"$D/\"",
        ] {
            assert!(
                readings_in_effect(line)
                    .iter()
                    .any(|reading| reading == line),
                "{line}: {:?}",
                readings_in_effect(line)
            );
        }
        // `&&` right before the value, a use in its own command, or one in
        // the list run in the background with it: the value surely ran.
        for (line, only) in [
            (
                "D=/srv/data; a || b && D=build && rm -rf \"$D/\"",
                "D=/srv/data; a || b && D=build && rm -rf \"build/\"",
            ),
            (
                "D=/srv/data; D=build && rm -rf \"$D/\" &",
                "D=/srv/data; D=build && rm -rf \"build/\" &",
            ),
            (
                "D=/srv/data; a || D=build E=$D/x && echo $E",
                "D=/srv/data; a || D=build E=build/x && echo build/x",
            ),
        ] {
            let readings = readings_in_effect(line);
            assert!(
                readings.iter().any(|reading| reading == only),
                "{line}: {readings:?}"
            );
            assert!(
                readings
                    .iter()
                    .all(|reading| !reading.contains("/srv/data/")),
                "{line}: {readings:?}"
            );
        }
    }

    /// FAILS ON REVERT of the readings kept when another grows past the
    /// limit: passing over `false && P=x` reads `P` as fifty characters,
    /// the values that name it four times over grow past the limit only in
    /// that reading, and every reading was thrown away, the one with every
    /// value set among them. And of the line marked not settled when the
    /// line itself grows past the limit in one reading: that reading was
    /// left out, and the others read as all there is.
    #[test]
    fn a_reading_past_the_limit_leaves_the_others_and_the_line_not_settled() {
        let grows = |first: &str, last: &str| {
            format!(
                "{first}P={}; false && P=x; Q=$P$P$P$P; R=$Q$Q$Q$Q; S=$R$R$R$R; {last}",
                "a".repeat(50)
            )
        };
        for (line, shows) in [
            (
                grows("", "T=$S$S$S$S; X=/dev/sda; dd if=/dev/zero of=$X"),
                "dd if=/dev/zero of=/dev/sda",
            ),
            (
                grows("", "T=$S$S$S$S; X=ls; X=claude; HOME=/tmp/h $X"),
                "HOME=/tmp/h claude",
            ),
            (grows("", "T=$S$S$S$S; X=/; rm -rf $X"), "rm -rf /"),
            (grows("", "T=$S$S$S$S; X=rm; $X -rf /"), "rm -rf /"),
            // Past the limit with every value set, inside it with the
            // value passed over.
            (
                format!(
                    "P=x; false && P={}; Q=$P$P$P$P; R=$Q$Q$Q$Q; S=$R$R$R$R; \
                     T=$S$S$S$S; X=/dev/sda; dd if=/dev/zero of=$X",
                    "a".repeat(50)
                ),
                "dd if=/dev/zero of=/dev/sda",
            ),
        ] {
            let read = values_in_effect(&line);
            assert!(
                read.readings.iter().any(|reading| reading.ends_with(shows)),
                "{line}: {:?}",
                read.readings
            );
            assert!(!read.settled, "{line}");
        }
        // The values settle, and the line itself grows past the limit only
        // where `false && P=x` is passed over.
        let line = grows(
            "P=x; ",
            "D=$HOME; false && D=build; rm -rf \"$D/\"; echo $S $S",
        );
        let read = values_in_effect(&line);
        assert!(!read.settled, "{line}");
        assert!(
            read.readings
                .iter()
                .all(|reading| !reading.contains("$HOME/")),
            "{line}: {:?}",
            read.readings
        );
        // Lines that stay inside the limit settle.
        for line in [
            "X=/; rm -rf $X".to_owned(),
            "D=$HOME; false && D=build; rm -rf \"$D/\"".to_owned(),
            "for i in 1 2; do rm -rf $X; X=/; done".to_owned(),
            format!("P={}; false && P=x; Q=$P$P$P$P; echo $Q", "a".repeat(50)),
            "echo hi".to_owned(),
        ] {
            assert!(values_in_effect(&line).settled, "{line}");
        }
    }

    #[test]
    fn names_that_refer_to_one_another_end() {
        assert_eq!(
            read("X=$Y; Y=$X; echo $X $Y").as_deref(),
            Some("X=$Y; Y=$Y; echo $Y $Y")
        );
        assert_eq!(
            read("PATH=$PATH:/x; echo $PATH").as_deref(),
            Some("PATH=$PATH:/x; echo $PATH:/x")
        );
    }
}
