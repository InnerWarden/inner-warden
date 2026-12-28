//! Which functions of a line only print and test.
//!
//! A call of a function is read with the function's body in its place, also
//! where the call stands in another function ([`super::nested_calls_written_out`]):
//! what the body reads from the call's input, runs, or does with the call's
//! arguments is then read where it happens. An installer calls its printing
//! helpers from everywhere, and a script of 22 KB was read as one of 48 KB.
//! A body that only prints and tests has nothing to add there: it reads no
//! input, runs no program, sets nothing and writes no file. Its definition
//! and the call, arguments included, stay in the line as written.
//!
//! What it prints matters where something takes it: [`output_goes_nowhere`]
//! says of a call that nothing does, and [`moves_its_own_output`] that the
//! line may hand its whole output on.

use super::{command_run_name, node_text, unquoted_name};
use tree_sitter::Node;

/// The most functions one inside another that are looked into.
const DEEP: usize = 6;

/// Whether every function `name` of the line only prints and tests. Any
/// piece of a body not known to do only that makes it `false`. `functions`:
/// the names and bodies the line defines.
pub(super) fn only_prints(name: &str, functions: &[(String, Node<'_>)], source: &[u8]) -> bool {
    named_only_prints(name, functions, source, 0)
}

fn named_only_prints(
    name: &str,
    functions: &[(String, Node<'_>)],
    source: &[u8],
    depth: usize,
) -> bool {
    let mut bodies = functions
        .iter()
        .filter(|(called, _)| called == name)
        .peekable();
    depth < DEEP
        && bodies.peek().is_some()
        && bodies.all(|(_, body)| node_only_prints(*body, functions, source, depth))
}

fn node_only_prints(
    node: Node<'_>,
    functions: &[(String, Node<'_>)],
    source: &[u8],
    depth: usize,
) -> bool {
    let known = match node.kind() {
        "compound_statement"
        | "if_statement"
        | "elif_clause"
        | "else_clause"
        | "case_statement"
        | "case_item"
        | "list"
        | "negated_command"
        | "unary_expression"
        | "binary_expression"
        | "command_name"
        | "word"
        | "string"
        | "string_content"
        | "raw_string"
        | "concatenation"
        | "number"
        | "simple_expansion"
        | "variable_name"
        | "special_variable_name"
        | "extglob_pattern"
        | "redirected_statement"
        | "comment"
        | "file_descriptor" => true,
        // `[[ $1 -eq 0 ]]` and `-v` read a value as arithmetic, or as the
        // name of a member: `a[$(cmd)]` runs the command.
        "test_operator" => !matches!(
            node_text(node, source).trim(),
            "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge" | "-v" | "-R"
        ),
        // `${x:=v}` sets the name, `${x@P}` runs what it holds; the place
        // of `${x:$n}` is arithmetic and `${!x}` reads the name `x` holds.
        "expansion" => {
            let text = node_text(node, source);
            !text.contains(['=', '@', '[', '(', '`'])
                && !text.starts_with("${!")
                && !text
                    .split_once(':')
                    .is_some_and(|(_, after)| !after.starts_with(['-', '+', '?']))
        }
        "file_redirect" => goes_to_the_terminal(&node_text(node, source)),
        "test_command" => {
            let mut words = Vec::new();
            words_of_a_test(node, &mut words);
            node_text(node, source).starts_with("[[") || tests_no_member(&words, source)
        }
        "command" => command_only_prints(node, functions, source, depth),
        _ => !node.is_named() && !matches!(node.kind(), "&" | "`" | "$(" | "<(" | ">(" | "(("),
    };
    let mut cursor = node.walk();
    known
        && !node.is_missing()
        && node
            .children(&mut cursor)
            .all(|child| node_only_prints(child, functions, source, depth))
}

fn command_only_prints(
    command: Node<'_>,
    functions: &[(String, Node<'_>)],
    source: &[u8],
    depth: usize,
) -> bool {
    let mut cursor = command.walk();
    let bare = command
        .children(&mut cursor)
        .next()
        .is_some_and(|first| first.kind() == "command_name");
    // `command -v name`, which runs nothing, has no name to run.
    let Some((name, _, arguments)) = command_run_name(command, source) else {
        let text = node_text(command, source);
        let mut words = text.split_whitespace();
        return bare
            && words.next() == Some("command")
            && words.next() == Some("-v")
            && !defines(functions, "command");
    };
    if !bare {
        return false;
    }
    if defines(functions, &name) {
        return named_only_prints(&name, functions, source, depth + 1);
    }
    match name.as_str() {
        "echo" | "true" | "false" | ":" | "return" | "type" => true,
        "[" | "test" => tests_no_member(&arguments, source),
        // `printf -v NAME` sets the name.
        "printf" => arguments
            .first()
            .is_some_and(|first| starts_plainly(&unquoted_name(&node_text(*first, source)))),
        _ => false,
    }
}

/// The words of a `[ ... ]`, out of the expressions the grammar makes of them.
fn words_of_a_test<'tree>(node: Node<'tree>, words: &mut Vec<Node<'tree>>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind().ends_with("_expression") {
            words_of_a_test(child, words);
        } else {
            words.push(child);
        }
    }
}

/// Whether the words of a `[` hold no `-v`, which reads its operand as a
/// member's name, written or made of a value: one that splits, or one where
/// the operator of a test of two words stands.
fn tests_no_member(arguments: &[Node<'_>], source: &[u8]) -> bool {
    let words: Vec<String> = arguments
        .iter()
        .map(|word| unquoted_name(&node_text(*word, source)))
        .filter(|word| word != "]")
        .collect();
    let splits = arguments.iter().any(|word| {
        matches!(
            word.kind(),
            "simple_expansion" | "expansion" | "concatenation"
        )
    });
    let operator = words.iter().find(|word| *word != "!");
    !splits
        && !words
            .iter()
            .any(|word| matches!(word.as_str(), "-v" | "-R"))
        && !(words.iter().filter(|word| *word != "!").count() == 2
            && operator.is_some_and(|word| word.contains('$')))
}

/// Whether a format's first character is written, and is no option's.
fn starts_plainly(format: &str) -> bool {
    !format.starts_with(['-', '$', '`'])
}

fn defines(functions: &[(String, Node<'_>)], name: &str) -> bool {
    functions.iter().any(|(defined, _)| defined == name)
}

/// Whether a redirect only sends output to the terminal or nowhere.
fn goes_to_the_terminal(redirect: &str) -> bool {
    let bare: String = redirect.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        bare.as_str(),
        ">&2" | "1>&2" | "2>&1" | ">/dev/null" | "1>/dev/null" | "2>/dev/null" | "&>/dev/null"
    )
}

/// Whether nothing on the line takes what `command` prints: it stands in no
/// pipeline, no substitution and under no redirect, up to the root of its
/// tree. Anything not known to leave the output alone takes it.
pub(super) fn output_goes_nowhere(command: Node<'_>) -> bool {
    let mut around = command.parent();
    while let Some(node) = around {
        if !matches!(
            node.kind(),
            "program"
                | "list"
                | "if_statement"
                | "elif_clause"
                | "else_clause"
                | "case_statement"
                | "case_item"
                | "while_statement"
                | "for_statement"
                | "do_group"
                | "compound_statement"
                | "negated_command"
        ) {
            return false;
        }
        around = node.parent();
    }
    true
}

/// Whether the line may point its own output, or a function's, somewhere
/// ([`output_goes_nowhere`] cannot see that from the call): `exec >file`, a
/// `coproc`, an `alias`, or a command of which the name or the code it runs
/// is not written on the line. What a substitution or a subshell does with
/// its output stays in it.
pub(super) fn moves_its_own_output(commands: &[Node<'_>], source: &[u8], text: &str) -> bool {
    text.contains("coproc")
        || commands.iter().any(|command| {
            let Some((name, _, arguments)) = command_run_name(*command, source) else {
                return false;
            };
            let moves = match name.as_str() {
                "source" | "." | "alias" | "enable" => true,
                "eval" => {
                    !arguments
                        .first()
                        .is_some_and(|run| runs_that_program(&node_text(*run, source)))
                        || an_exec_before_a_redirect(text)
                }
                "exec" => {
                    command
                        .parent()
                        .is_some_and(|around| around.kind() == "redirected_statement")
                        || node_text(*command, source).contains(['<', '>'])
                }
                name => name.contains(['$', '`']),
            };
            moves && !in_a_shell_of_its_own(*command)
        })
}

/// Whether the first word of an `eval` names a program, which then runs
/// with the words after it, and no builtin that changes the shell.
fn runs_that_program(word: &str) -> bool {
    word.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && !matches!(
            word,
            "exec" | "eval" | "source" | "alias" | "enable" | "command" | "builtin" | "coproc"
        )
}

/// Whether some line of `text` has an `exec` and a redirect after it,
/// quoted or not: a value the line hands an `eval`.
fn an_exec_before_a_redirect(text: &str) -> bool {
    text.lines().any(|line| {
        line.find("exec")
            .is_some_and(|at| line[at..].contains(['<', '>']))
    })
}

fn in_a_shell_of_its_own(command: Node<'_>) -> bool {
    let mut around = command.parent();
    while let Some(node) = around {
        if matches!(
            node.kind(),
            "command_substitution" | "process_substitution" | "subshell"
        ) {
            return true;
        }
        around = node.parent();
    }
    false
}
