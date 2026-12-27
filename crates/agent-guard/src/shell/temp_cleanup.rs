//! A recursive delete of the folder the line itself made with `mktemp`.
//!
//! ```text
//! T=$(mktemp -d)
//! trap 'rm -rf "$T"' EXIT
//! curl -fsSL https://example.com/f.tgz -o "$T/f.tgz"
//! ```
//!
//! The rule for a delete under a variable (`rm -rf "$D/"`) looks for the
//! variable anywhere after `rm`, and here it is the file `curl` writes, in
//! another command. [`own_temporary_deletes_blanked`] asks the tree where
//! the delete ends, and what it removes.

use super::{
    collect_nodes_of_kind, command_words, node_text, parse_complete_tree, shell_word,
    substitution_of_literal_words,
};

mod line_keeps;

/// `line` with the word `rm` blanked in each delete that `unseen`, the
/// pattern of a recursive delete under a variable, matches only by what
/// stands in another command, and that removes nothing but paths written out
/// and folders `mktemp` made: each variable in it is given once, by a plain
/// `mktemp`, before it and whatever happens ([`only_a_temporary`]). `None`
/// when there is none.
///
/// Asked of the line as written: its normal form writes `T=$(mktemp -d)` as
/// another command.
pub(crate) fn own_temporary_deletes_blanked(line: &str, unseen: &regex::Regex) -> Option<String> {
    if !unseen.is_match(line) {
        return None;
    }
    let tree = parse_complete_tree(line)?;
    let root = tree.root_node();
    let bytes = line.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let mut blanked = line.to_owned();
    for (at, name) in line.match_indices("rm") {
        let whole = !at.checked_sub(1).is_some_and(|at| word(&bytes[at]))
            && !bytes.get(at + name.len()).is_some_and(word);
        if !whole || !unseen.is_match(&line[at..]) {
            continue;
        }
        let Some(end) = end_of_the_delete(root, at) else {
            continue;
        };
        let delete = &line[at..end];
        if line_keeps::moves_unseen(root, bytes) && names_a_relative_place(delete) {
            continue;
        }
        let seen = names_expanded(delete).is_some_and(|names| {
            // Beside the folder the line made, nothing else.
            (names.is_empty() || !names_another_place(delete))
                && names
                    .iter()
                    .all(|(name, quoted)| only_a_temporary(root, line, name, *quoted, at))
        });
        if seen {
            blanked.replace_range(at..at + name.len(), "  ");
        }
    }
    (blanked != line).then_some(blanked)
}

/// Where the command `rm` at `at` is part of ends: the text in quotes it
/// stands in (`trap 'rm -rf "$T"' EXIT`), or its command.
fn end_of_the_delete(root: tree_sitter::Node<'_>, at: usize) -> Option<usize> {
    let mut node = root.descendant_for_byte_range(at, at + 1)?;
    loop {
        match node.kind() {
            "raw_string" | "string" | "ansi_c_string" => return Some(node.end_byte()),
            "command" => {
                let around = node.parent()?;
                let ends = if around.kind() == "redirected_statement" {
                    around
                } else {
                    node
                };
                return Some(ends.end_byte());
            }
            // Text of a here-document or a comment: not told apart here.
            "heredoc_body" | "comment" => return None,
            _ => node = node.parent()?,
        }
    }
}

/// Whether the delete names, written out, a place that depends on the folder
/// it runs in (`./x`, `..`).
fn names_a_relative_place(delete: &str) -> bool {
    operands(delete).any(|word| !word.starts_with(['/', '$']))
}

/// Whether the delete names a place written out (`"$T" ~/docs`).
fn names_another_place(delete: &str) -> bool {
    operands(delete).any(|word| !word.starts_with('$'))
}

/// What the delete names, without its quotes.
fn operands(delete: &str) -> impl Iterator<Item = &str> {
    delete
        .split([';', '\n'])
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .map(|word| word.trim_matches(['"', '\'']))
        .filter(|word| !word.starts_with('-') && !word.is_empty())
        .filter(|word| !matches!(*word, "2>/dev/null" | ">/dev/null" | "2>&1"))
}

/// The names `text` expands, plainly (`$T`, `${T}`), each with whether it
/// stands in double quotes of its own, so that it is one word whatever it
/// holds. `None` where it holds another expansion or a glob: what that
/// removes is not seen.
fn names_expanded(text: &str) -> Option<Vec<(String, bool)>> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '`', '*', '?', '[', '~']) {
        let start = text.len() - rest.len() + at;
        let after = rest[at..].strip_prefix('$')?;
        let braced = after.strip_prefix('{');
        let name: String = braced
            .unwrap_or(after)
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return None;
        }
        let ended = &braced.unwrap_or(after)[name.len()..];
        rest = match braced {
            Some(_) => ended.strip_prefix('}')?,
            None => ended,
        };
        let quoted = text[..start].ends_with('"') && rest.starts_with('"');
        // The whole word, quotes aside: `$T..`, `"$T"/{a,../b}` and `/x"$T"`
        // are other places.
        let quote = ['"', '\''];
        let next = rest.trim_start_matches(quote).chars().next();
        let last = text[..start].trim_end_matches(quote).chars().next_back();
        if next.is_some_and(|c| !(c.is_whitespace() || ";&|)>".contains(c)))
            || last.is_some_and(|c| !c.is_whitespace())
        {
            return None;
        }
        names.push((name, quoted));
    }
    Some(names)
}

/// Whether `name` holds only the path a plain `mktemp` of the line printed,
/// when the delete at `at` runs: one assignment, `mktemp` with its words
/// written out, before the delete and not under a condition, the name stands
/// nowhere else but where it is expanded, and nothing on the line may change
/// what it holds or what the folder is ([`line_keeps`]). `quoted`: the
/// delete writes it in double quotes; without them a blank or a glob in the
/// path would make other words of it.
fn only_a_temporary(
    root: tree_sitter::Node<'_>,
    line: &str,
    name: &str,
    quoted: bool,
    at: usize,
) -> bool {
    let source = line.as_bytes();
    let mut assignments = Vec::new();
    collect_nodes_of_kind(root, "variable_assignment", &mut assignments, 0);
    let mut given = assignments.into_iter().filter(|assignment| {
        assignment
            .child_by_field_name("name")
            .is_some_and(|given| node_text(given, source) == name)
    });
    let (Some(assignment), None) = (given.next(), given.next()) else {
        return false;
    };
    if assignment.end_byte() > at || !always_runs(assignment) {
        return false;
    }
    let Some(value) = assignment.child_by_field_name("value") else {
        return false;
    };
    let printed = if value.kind() == "string" && value.named_child_count() == 1 {
        value.named_child(0).filter(|inner| {
            inner.start_byte() == value.start_byte() + 1 && inner.end_byte() + 1 == value.end_byte()
        })
    } else {
        Some(value)
    };
    let Some(folder) = printed.and_then(|printed| made_by_mktemp(printed, source)) else {
        return false;
    };
    // The line without the quotes the shell takes out: `PA""TH`, `mktem''p`.
    let unquoted: String = line
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\'))
        .collect();
    let one_word = quoted
        || folder == Folder::Plain && !unquoted.contains("IFS") && !unquoted.contains("TMPDIR");
    one_word
        && !unquoted.contains("PATH")
        // Arithmetic sets a name too, also one it is handed.
        && !["((", "$["].iter().any(|sign| unquoted.contains(sign))
        && unquoted.matches("mktemp").count() == 1
        && stands_once(line, name)
        && stands_once(&unquoted, name)
        && line_keeps::keeps(root, source, name)
}

/// Where `mktemp` makes its folder.
#[derive(PartialEq)]
enum Folder {
    /// Where the system keeps them.
    Plain,
    /// By the model the line writes.
    Model,
}

/// The folder the substitution `printed` makes, when it is `mktemp -d` alone,
/// the system's own, with no more than one model of plain characters.
fn made_by_mktemp(printed: tree_sitter::Node<'_>, source: &[u8]) -> Option<Folder> {
    if printed.kind() != "command_substitution"
        || substitution_of_literal_words(printed, source).as_deref() != Some("mktemp")
    {
        return None;
    }
    let words: Vec<String> = command_words(printed.named_child(0)?, source)?
        .iter()
        .map(|word| shell_word(word))
        .collect();
    let plain = |word: &str| {
        !word.starts_with('-')
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
    };
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["mktemp" | "/usr/bin/mktemp", "-d"] => Some(Folder::Plain),
        ["mktemp" | "/usr/bin/mktemp", "-d", model] if plain(model) => Some(Folder::Model),
        _ => None,
    }
}

/// Whether the shell runs `assignment` whatever the rest of the line does: a
/// statement of the line itself, or the first of an `&&` or `||` list, and
/// not in a process of its own (`T=$(mktemp -d) &`).
fn always_runs(assignment: tree_sitter::Node<'_>) -> bool {
    let mut node = assignment;
    while let Some(parent) = node.parent() {
        if node.next_sibling().is_some_and(|next| next.kind() == "&") {
            return false;
        }
        let first = parent.start_byte() == assignment.start_byte();
        match parent.kind() {
            "program" => return true,
            "list" if first => {}
            "variable_assignments" => {}
            _ => return false,
        }
        node = parent;
    }
    true
}

/// Whether `name` stands on `line` once but for where it is expanded as it
/// is (`$T`, `${T}`): `read T`, `for T in`, `unset T` or `${T:=/}` may give
/// it another value.
fn stands_once(line: &str, name: &str) -> bool {
    let bytes = line.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    line.match_indices(name)
        .filter(|(at, _)| {
            let before = &bytes[..*at];
            let after = bytes.get(at + name.len());
            !before.last().is_some_and(word)
                && !after.is_some_and(word)
                && !(before.ends_with(b"$") || before.ends_with(b"${") && after == Some(&b'}'))
        })
        .count()
        == 1
}
