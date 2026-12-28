//! What may stand on a line beside code that writes files, for nothing the
//! code wrote to run there.
//!
//! What can run a file is no list that can be closed (`sh < f`, `make -f f`,
//! `PATH=...`, a git hook, a module by its folder), so the list is of what
//! runs none: programs that show, count, compare or delete.

use super::{
    collect_all_commands, collect_nodes_of_kind, command_words, effective_command_words,
    node_contains_kind, node_text, normalized_command_name, python_writes::names_no_module,
    shell_word, substitution_of_literal_words, PATH_PRINTERS,
};
use tree_sitter::Node;

/// Programs that run nothing of a file they are given, nor put it anywhere.
const RUNS_NOTHING: &[&str] = &[
    "cat", "ls", "rm", "mkdir", "test", "[", "echo", "printf", "wc", "head", "tail", "grep",
    "diff", "cmp", "mktemp", "true", ":", "exit",
];

/// Whether every other command of the line of `code` runs nothing the code
/// writes: each is of [`RUNS_NOTHING`], no function, loop or trap runs text
/// later but a `trap` that only removes, no name but one `mktemp` fills is
/// set, and no output goes to a file after the code.
pub(super) fn nothing_beside_runs_a_file(root: Node<'_>, code: Node<'_>, source: &[u8]) -> bool {
    let runs_later = [
        "function_definition",
        "for_statement",
        "c_style_for_statement",
        "while_statement",
        "declaration_command",
        "unset_command",
    ];
    if runs_later
        .iter()
        .any(|kind| node_contains_kind(root, kind, 0))
    {
        return false;
    }
    let nodes = |kind: &str| {
        let mut found = Vec::new();
        collect_nodes_of_kind(root, kind, &mut found, 0);
        found
    };
    let mut commands = Vec::new();
    collect_all_commands(root, &mut commands, 0);
    nodes("variable_assignment")
        .into_iter()
        .all(|assignment| names_a_new_folder(assignment, source))
        && nodes("file_redirect")
            .into_iter()
            .all(|redirect| writes_no_file(&node_text(redirect, source)))
        && is_handed_no_module(root, code, source)
        && commands
            .into_iter()
            .filter(|command| command.id() != code.id())
            .all(|command| runs_nothing(command, command.end_byte() <= code.start_byte(), source))
}

/// Whether each argument `code` may write to is no file Python imports: one
/// with its name written out ([`names_no_module`]), or the path `mktemp`
/// prints, whose name nobody chose.
fn is_handed_no_module(root: Node<'_>, code: Node<'_>, source: &[u8]) -> bool {
    let Some(words) = command_words(code, source) else {
        return false;
    };
    let mut arguments = words[1..].iter().skip_while(|word| {
        matches!(
            word.as_str(),
            "-I" | "-E" | "-s" | "-S" | "-B" | "-u" | "-P"
        )
    });
    if arguments.next().is_some_and(|word| word != "-") {
        return false;
    }
    let mut substitutions = Vec::new();
    collect_nodes_of_kind(root, "command_substitution", &mut substitutions, 0);
    let mut assignments = Vec::new();
    collect_nodes_of_kind(root, "variable_assignment", &mut assignments, 0);
    let all_mktemp = substitutions
        .into_iter()
        .filter(|one| one.start_byte() < code.end_byte())
        .all(|one| substitution_of_literal_words(one, source).as_deref() == Some("mktemp"));
    let is_mktemps = |word: &str| {
        let word = word.trim_matches('"');
        all_mktemp
            && (word.starts_with("$(")
                && word.ends_with(')')
                && word.matches(['$', ')']).count() == 2
                || assignments
                    .iter()
                    .filter_map(|one| one.child_by_field_name("name"))
                    .map(|name| node_text(name, source))
                    .any(|name| word == format!("${name}") || word == format!("${{{name}}}")))
    };
    arguments.all(|word| is_mktemps(word) || is_written_to_no_module(word))
}

/// Whether the shell word `word` ends in a name written out that Python does
/// not import, in no hidden folder.
fn is_written_to_no_module(word: &str) -> bool {
    let word = shell_word(word);
    let (folder, name) = word.rsplit_once('/').unwrap_or(("", &word));
    names_no_module(name)
        && folder
            .split('/')
            .all(|part| matches!(part, "" | "." | "..") || !part.starts_with('.'))
}

/// `tmp=$(mktemp -d)`, or a path another program prints, under a name no
/// program of the list looks for programs or libraries by.
fn names_a_new_folder(assignment: Node<'_>, source: &[u8]) -> bool {
    let (Some(name), Some(value)) = (
        assignment.child_by_field_name("name"),
        assignment.child_by_field_name("value"),
    ) else {
        return false;
    };
    let name = node_text(name, source).to_ascii_uppercase();
    let looked_for = name.ends_with("PATH")
        || ["LD_", "DYLD_", "BASH", "IFS", "ENV"]
            .iter()
            .any(|start| name.starts_with(start));
    let value = if value.kind() == "string" && value.named_child_count() == 1 {
        value.named_child(0).unwrap_or(value)
    } else {
        value
    };
    !looked_for
        && value.kind() == "command_substitution"
        && substitution_of_literal_words(value, source)
            .is_some_and(|name| name == "mktemp" || PATH_PRINTERS.contains(&name.as_str()))
}

/// A redirection that is read, or one to nowhere or to another stream.
fn writes_no_file(redirect: &str) -> bool {
    let redirect = redirect.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
    match redirect.strip_prefix('>') {
        Some(to) => {
            let to = to.trim_start_matches(['>', '|']).trim();
            to == "/dev/null" || matches!(to, "&1" | "&2")
        }
        None => redirect.starts_with('<') && !redirect.starts_with("<>"),
    }
}

/// Whether `command` runs nothing the code wrote. `before`: it ends before
/// the code starts.
fn runs_nothing(command: Node<'_>, before: bool, source: &[u8]) -> bool {
    let Some(words) = command_words(command, source) else {
        return false;
    };
    let Some(effective) = effective_command_words(&words, 0) else {
        return false;
    };
    // As written, not by its path: `$tmp/cat` is a file the code may write.
    let written = shell_word(&effective[0]);
    let name = normalized_command_name(&effective[0]);
    let arguments: Vec<String> = effective[1..].iter().map(|word| shell_word(word)).collect();
    if written != name && written != format!("/usr/bin/{name}") && written != format!("/bin/{name}")
    {
        return false;
    }
    match name.as_str() {
        "printf" => arguments
            .first()
            .is_some_and(|format| !format.starts_with(['-', '$', '`'])),
        // Copied there for the code to read; after it, it may copy what the
        // code wrote to where it runs. A module copied beside the code runs.
        "cp" => {
            before
                && arguments
                    .last()
                    .is_some_and(|to| is_written_to_no_module(to))
        }
        "set" => arguments.iter().all(|word| {
            matches!(
                word.as_str(),
                "-e" | "-u" | "-eu" | "-ex" | "-euo" | "pipefail"
            )
        }),
        // `node --check FILE` reads the syntax and runs nothing.
        "node" => {
            arguments.len() == 2 && arguments[0] == "--check" && !arguments[1].starts_with('-')
        }
        "trap" => arguments.first().is_some_and(|text| only_removes(text)),
        "pwd" | "dirname" | "realpath" | "readlink" | "basename" => true,
        name => RUNS_NOTHING.contains(&name),
    }
}

/// The text of a `trap` that is one `rm` and names nothing it runs.
fn only_removes(text: &str) -> bool {
    text.starts_with("rm ") && !text.contains([';', '&', '|', '`', '(', '<', '>', '\n'])
}
