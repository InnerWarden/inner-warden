//! Whether a line leaves a name `mktemp` filled, and the folder it names, as
//! `mktemp` left them.
//!
//! A name changes with no sign of it where a builtin is handed the name in a
//! word the line builds (`read "$x"`), or where the line runs text it does
//! not show. The folder holds more than the line made where something of
//! elsewhere is moved or mounted there: the delete would take it too.

use super::super::{
    collect_all_commands, collect_nodes_of_kind, command_words, effective_command_words, node_text,
    normalized_command_name, shell_word,
};
use tree_sitter::Node;

/// Builtins that run text the line does not show, or give a word another
/// meaning.
const RUNS_UNSEEN: &[&str] = &[
    "eval", "source", ".", "fc", "enable", "alias", "hash", "bind", "shopt", "builtin", "coproc",
];

/// Builtins that set a name they are handed.
const SETS_A_NAME: &[&str] = &[
    "read",
    "mapfile",
    "readarray",
    "getopts",
    "let",
    "unset",
    "declare",
    "typeset",
    "local",
    "readonly",
    "export",
    "wait",
    "print",
];

/// Programs that put another folder in the place of one.
const MOUNTS: &[&str] = &[
    "mount",
    "umount",
    "bindfs",
    "sshfs",
    "fusermount",
    "unshare",
];

/// Programs that take what they are given away from where it was.
const MOVES: &[&str] = &["mv", "rsync", "move"];

/// Whether nothing on the line under `root` may change what `name` holds, or
/// put in the folder it names something the line did not make.
pub(super) fn keeps(root: Node<'_>, source: &[u8], name: &str) -> bool {
    // `declare`, `export` and `unset` are statements to the grammar.
    let mut statements = Vec::new();
    for kind in ["declaration_command", "unset_command"] {
        collect_nodes_of_kind(root, kind, &mut statements, 0);
    }
    let named_in_view = statements.into_iter().all(|statement| {
        let mut cursor = statement.walk();
        let words: Vec<Node<'_>> = statement.named_children(&mut cursor).collect();
        words.into_iter().all(|word| {
            word.kind() == "variable_assignment" || is_written_out(&node_text(word, source))
        })
    });
    if !named_in_view {
        return false;
    }
    let mut commands = Vec::new();
    collect_all_commands(root, &mut commands, 0);
    let Some(commands) = commands
        .into_iter()
        .map(|command| command_words(command, source))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let reaches = reaches_the_folder(root, source, &commands, name);
    commands
        .iter()
        .all(|words| leaves_as_they_are(words, name, reaches))
}

/// Whether the line moves to a folder it does not write out (`cd "$T/.."`).
pub(super) fn moves_unseen(root: Node<'_>, source: &[u8]) -> bool {
    let mut commands = Vec::new();
    collect_all_commands(root, &mut commands, 0);
    commands
        .into_iter()
        .filter_map(|command| command_words(command, source))
        .any(|words| {
            matches!(normalized_command_name(&words[0]).as_str(), "cd" | "pushd")
                && !words.iter().all(|word| is_written_out(word))
        })
}

/// Whether the line may name the folder by other words than `$name`: it
/// moves there, or gives its path to another name.
fn reaches_the_folder(root: Node<'_>, source: &[u8], commands: &[Vec<String>], name: &str) -> bool {
    let mut assignments = Vec::new();
    collect_nodes_of_kind(root, "variable_assignment", &mut assignments, 0);
    assignments.into_iter().any(|assignment| {
        assignment
            .child_by_field_name("value")
            .is_some_and(|value| expands(&node_text(value, source), name))
    }) || commands
        .iter()
        .any(|words| matches!(normalized_command_name(&words[0]).as_str(), "cd" | "pushd"))
}

fn leaves_as_they_are(words: &[String], name: &str, reaches: bool) -> bool {
    // What a launcher runs is asked with its words; one not read is not one
    // of the builtins below, which no launcher but `command` runs.
    let effective = effective_command_words(words, 0).unwrap_or(words);
    let program = normalized_command_name(&effective[0]);
    let arguments = &effective[1..];
    if !is_written_out(&effective[0]) {
        return false;
    }
    // `find ... -exec mv`, `sh -c 'mount ...'`.
    let hands_on_a_move = arguments.iter().any(|word| {
        shell_word(word)
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .any(|word| MOVES.contains(&word) || MOUNTS.contains(&word))
    });
    if hands_on_a_move
        || RUNS_UNSEEN.contains(&program.as_str())
        || MOUNTS.contains(&program.as_str())
    {
        return false;
    }
    match program.as_str() {
        "trap" => arguments
            .first()
            .is_none_or(|text| only_cleans(&shell_word(text), name)),
        // `printf -v NAME`, also from a word that is not written out.
        "printf" => arguments.first().is_none_or(|word| {
            let word = shell_word(word);
            !word.starts_with(['$', '`', '-']) || word == "--"
        }),
        // Anything may leave the folder; into it goes only what the line
        // names by another place.
        program if MOVES.contains(&program) => arguments.last().is_some_and(|to| {
            !arguments.iter().any(|word| {
                let word = shell_word(word);
                word.starts_with("-t") || word.starts_with("--target")
            }) && !expands(to, name)
                && (!reaches || shell_word(to).starts_with('/') && is_written_out(to))
        }),
        program if SETS_A_NAME.contains(&program) => {
            arguments.iter().all(|word| is_written_out(word))
        }
        _ => true,
    }
}

/// Whether the shell takes `word` as it is written, quotes aside.
fn is_written_out(word: &str) -> bool {
    !word.contains(['$', '`', '*', '?', '[', '{', '\\', '~'])
}

fn expands(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        (text[..at].ends_with('$') || text[..at].ends_with("${"))
            && !text[at + name.len()..].starts_with(|c: char| c == '_' || c.is_ascii_alphanumeric())
    })
}

/// Whether the text of a `trap` only deletes, says something and ends: it
/// expands no name but `name` and the last status.
fn only_cleans(text: &str, name: &str) -> bool {
    let known = format!("${{{name}}}");
    let plain = text
        .replace(&known, "")
        .replace("$?", "")
        .replace(&format!("${name}"), "");
    !plain.contains(['$', '`', '<', '>', '(', '{', '&', '|', '\\'])
        && text.split([';', '\n']).all(|part| {
            let first = part.split_whitespace().next().unwrap_or_default();
            matches!(first, "" | "-" | "rm" | "echo" | "exit" | "true" | ":")
        })
}
