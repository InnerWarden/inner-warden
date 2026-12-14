//! A list of commands before a redirected pipe: `a && node --version && npm
//! test 2>&1 | tail -20`. Bash binds the pipe tighter than `&&`, so only the
//! last command's output goes to `tail`, and `node --version` reads nothing.
//! The tree hangs the redirection on the whole list and reads the line as
//! `{ a && node --version && npm test; } 2>&1 | tail -20`; the check then
//! took `node`, in the first element of the pipeline, for a reader of the
//! pipe. Measured 2026-12-14 with the hook on 1.6.18, 1.6.19 and 1.6.20:
//! each refused, "shell data is structurally fed into a code interpreter".
//! Nothing in the first element of a pipeline reads the pipe, however that
//! element is built.

use innerwarden_agent_guard::mcp::analyze_command;

fn verdict(command: &str) -> String {
    analyze_command(command, None).recommendation
}

/// FAILS ON REVERT of `pipeline_first_element_end` (each was deny).
#[test]
fn an_interpreter_in_the_list_before_a_redirected_pipe_reads_no_pipe() {
    for command in [
        "cd x && node --version && npm test 2>&1 | tail -20",
        "cd x && python3 --version && pytest -q 2>&1 | tail -5",
        "true && node --version && ls 2>&1 | tail",
        "true && node --version && ls 2>/dev/null | tail",
        "{ true && node --version && ls; } 2>&1 | tail",
        "cd app && ruby -v && bundle exec rspec 2>&1 | tail -30",
        // The redirected pipe need not end the list: a command after the
        // interpreter, with `2>&1` before a pipe, in the middle.
        "mkdir -p /tmp/pq && cd /tmp/pq && node --version && npm init -y >/dev/null \
         && npm install date-fns 2>&1 | tail -2 \
         && node -p \"require('date-fns/package.json').version\"",
        "cd x && python3 --version && pip install rich 2>&1 | tail -1 && python3 -c 'import rich'",
    ] {
        assert_eq!(verdict(command), "allow", "{command}");
    }
}

/// What a later element of the pipe reads as code stays refused, wherever
/// the list puts the writer.
#[test]
fn data_piped_into_an_interpreter_after_a_list_is_still_refused() {
    for command in [
        "cat f | python3",
        "cat f 2>&1 | node",
        "true && cat f 2>&1 | python3",
        "cd x && node --version && cat f 2>&1 | node",
        "{ true && cat f; } 2>&1 | python3",
        "true && ls 2>&1 | tail | python3",
    ] {
        assert_eq!(verdict(command), "deny", "{command}");
    }
    // A download into an interpreter keeps its own verdict (review for an
    // installer shape), never allow.
    for command in [
        "curl -s x | node",
        "a && curl x 2>&1 | node -",
        "{ a && curl x; } 2>&1 | node -",
    ] {
        assert_ne!(verdict(command), "allow", "{command}");
    }
}
