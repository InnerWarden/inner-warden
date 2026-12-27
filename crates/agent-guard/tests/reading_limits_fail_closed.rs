//! A line longer or deeper than the guard reads as one tree.
//!
//! The guard reads a line through one tree of at most 16,384 nodes and 64
//! levels. A line past that was scanned as raw text only, so padding a line
//! with words kept what ran at its end from every structural check:
//! `: a a a ... ; cat f | sh` was allowed while `cat f | sh` was refused
//! (measured 2026-12-21 on 1.6.20). And the members of a pipeline were
//! looked for only 16 levels down, so a shell in 17 braces at the end of a
//! pipe read nothing. Now the pieces of such a line that fit are read on
//! their own, and a piece that does not fit and runs code is refused.

use innerwarden_agent_guard::mcp::{analyze_command, CommandAnalysis};
use innerwarden_agent_guard::posture::{self, Posture};

/// More words than the 16,384 nodes of the guard's budget: each bare word
/// is one node.
const PAD_WORDS: usize = 20_000;

fn padding() -> String {
    "a ".repeat(PAD_WORDS)
}

fn refuses(posture: Posture, analysis: &CommandAnalysis) -> bool {
    posture::refuses(
        posture,
        analysis.recommendation == "deny",
        &serde_json::to_value(analysis).expect("verdict"),
    )
}

fn assert_refused_in_every_posture(line: &str) {
    let analysis = analyze_command(line, None);
    for posture in [Posture::Default, Posture::Strict] {
        assert!(
            refuses(posture, &analysis),
            "{posture:?} let through a line of {} bytes ending `{}`: {:?}",
            line.len(),
            &line[line.len().saturating_sub(40)..],
            analysis.signals
        );
    }
}

/// FAILS ON REVERT of the pieces read in `analyze_command`
/// (`pieces_within_budget`): each was allow.
#[test]
fn a_padded_line_still_reads_what_its_last_statement_feeds_to_a_shell() {
    let pad = padding();
    for line in [
        format!(": {pad}; cat f | sh"),
        format!(": {pad}; echo aGk= | base64 -d | sh"),
        format!(": {pad} && cat f | python3"),
        format!("cat f | sh; : {pad}"),
        format!(": {pad}\ncat f | bash"),
    ] {
        assert_refused_in_every_posture(&line);
    }
}

/// A statement that alone holds more than the guard reads, and runs code,
/// is refused: what it runs is not read.
///
/// FAILS ON REVERT of `shell_reading_over_budget` at 60 for an unread piece
/// that runs code, and of that signal in the high-certainty class.
#[test]
fn a_statement_past_the_budget_that_runs_code_is_refused() {
    let pad = padding();
    for line in [
        format!("cat f {pad} | sh"),
        format!("python3 -c 'print(1)' {pad}"),
        format!("echo x | {}sh; {}", "{ ".repeat(70), "}; ".repeat(70)),
    ] {
        assert_refused_in_every_posture(&line);
    }
}

/// A long line of plain words, or one whose long statement runs nothing,
/// is left as before.
#[test]
fn a_long_benign_line_is_not_refused() {
    let pad = padding();
    for line in [
        format!("echo {pad}"),
        format!(": {pad}; ls -la"),
        format!("printf '%s\\n' {pad} > words.txt"),
    ] {
        let analysis = analyze_command(&line, None);
        assert!(
            !refuses(Posture::Default, &analysis),
            "refused a long benign line: {:?}",
            analysis.signals
        );
    }
}

/// A shell nested in more braces than the old 16 levels at the end of a
/// pipe reads the pipe.
///
/// FAILS ON REVERT of `collect_commands` walking `MAX_AST_DEPTH` levels.
#[test]
fn a_shell_in_seventeen_braces_at_the_end_of_a_pipe_reads_it() {
    for braces in [17, 30] {
        let line = format!(
            "echo x | {}sh; {}",
            "{ ".repeat(braces),
            "}; ".repeat(braces)
        );
        let analysis = analyze_command(line.trim_end(), None);
        assert!(
            refuses(Posture::Default, &analysis),
            "{braces} braces: {:?}",
            analysis.signals
        );
    }
}
