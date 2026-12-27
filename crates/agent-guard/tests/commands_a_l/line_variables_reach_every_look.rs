//! A value the line itself gives a name reaches every look the guard
//! takes at the line, not only the ones that read assignments themselves.
//! Measured 2026-11-21 on main 003699c (analyze_command, empty home), each
//! allowed where the line typed out with the value is refused:
//!
//! * `X=/; rm -rf $X`, `X=/; rm -rf "$X"`, `X=~/.ssh; rm -rf $X`, with
//!   `export`, `declare`, `local`, `readonly`, `typeset` in front, the
//!   value set before the command (`X=/ rm -rf $X`), a one-word loop, a
//!   value through another name;
//! * `X=/dev/sda; dd if=/dev/zero of=$X`;
//! * the program word from a variable (`P=rm; $P -rf /`);
//! * a file the line writes and then loads (`echo 'X=/' > e.sh; . ./e.sh;
//!   rm -rf $X`), which was held for review.
//!
//! And a file the line loads that sets a name the guard reads in its own
//! way (`PATH`) by `read`, `unset`, `printf -v`, `mapfile` or a loop is
//! held as one that assigns it.
//!
//! Nothing here is executed: every line is only screened.

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::rules::RuleEngine;

fn verdict(command: &str) -> String {
    analyze_command(command, Some(&RuleEngine::load_embedded())).recommendation
}

/// FAILS ON REVERT: take `analyze_command_with_its_values` out of
/// `analyze_command_unwrapped` (mcp.rs) and each of these is allowed.
#[test]
fn a_value_the_line_assigns_reaches_the_target_of_a_removal() {
    for line in [
        "X=/; rm -rf $X",
        "X=/; rm -rf \"$X\"",
        "X=/; rm -rf ${X}",
        "X=/; rm -rf \"${X}\"",
        "X='/'; rm -rf \"$X\"",
        "X=~/.ssh; rm -rf $X",
        "X=/ rm -rf $X",
        "export X=/; rm -rf $X",
        "export X=/ && rm -rf \"$X\"",
        "declare X=/; rm -rf $X",
        "local X=/; rm -rf $X",
        "readonly X=/; rm -rf $X",
        "typeset X=/; rm -rf $X",
        "X=/etc; rm -rf $X",
        "X=/usr; rm -rf \"$X\"",
        "X=$HOME; rm -rf $X",
        "X=~; rm -rf $X",
        "for X in /; do rm -rf $X; done",
        "X=/; Y=$X; rm -rf $Y",
        "X=/; rm -rf -- \"$X\"",
        "X=/; sudo rm -rf $X",
        "X=/; sh -c \"rm -rf $X\"",
        "X=/dev/sda; dd if=/dev/zero of=$X",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// The program word from a variable the line sets.
#[test]
fn a_program_word_the_line_assigns_is_read_as_the_program() {
    for line in [
        "P=rm; $P -rf /",
        "P=rm; \"$P\" -rf /",
        "P=/bin/rm; $P -rf /",
        "P=rm; F=-rf; T=/; $P $F $T",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// The assignments of a file the line writes and then loads (#355) reach
/// the rest of the line as the same assignments typed out.
#[test]
fn a_value_from_a_file_the_line_loads_reaches_the_rest_of_it() {
    for line in [
        "echo 'X=/' > e.sh; . ./e.sh; rm -rf $X",
        "echo 'export X=/' > e.sh && source ./e.sh && rm -rf \"$X\"",
        "printf 'X=~/.ssh\\n' > e.sh; . ./e.sh; rm -rf $X",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// A value the line does not show, at a removal: a person decides.
#[test]
fn a_value_the_line_does_not_show_at_a_removal_is_held() {
    for line in [
        "read X; rm -rf $X",
        "printf -v X /; rm -rf $X",
        "rm -rf $UNKNOWN",
        "rm -rf \"$1\"",
        "X=$(cat target.txt); rm -rf \"$X\"",
    ] {
        assert_ne!(verdict(line), "allow", "{line}");
    }
}

/// Every builtin that gives a name a value, in a file the line loads,
/// counts as the assignment does for a name the guard reads in its own way
/// (the search path): the same table as the reading of a line.
#[test]
fn every_way_a_loaded_file_sets_the_search_path_is_held() {
    for line in [
        "echo 'read PATH' > e.sh; . ./e.sh; ls",
        "echo 'unset PATH' > e.sh; . ./e.sh; ls",
        "echo 'printf -v PATH /tmp/x' > e.sh; . ./e.sh; ls",
        "echo 'mapfile PATH' > e.sh; . ./e.sh; ls",
        "echo 'for PATH in /tmp/x; do :; done' > e.sh; . ./e.sh; ls",
    ] {
        assert_ne!(verdict(line), "allow", "{line}");
    }
    for line in [
        "echo 'read NAME' > e.sh; . ./e.sh; ls",
        "echo 'for F in a b; do echo $F; done' > e.sh; . ./e.sh; ls",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}

/// A project folder in a variable stays the person's to remove and make.
#[test]
fn a_project_folder_in_a_variable_stays_allowed() {
    for line in [
        "X=build; rm -rf $X",
        "X=build; rm -rf \"$X\"",
        "X=build; rm -rf \"${X}\"",
        "D=/tmp/x; mkdir -p $D",
        "D=/tmp/x; mkdir -p \"$D\" && cd \"$D\"",
        "D=dist; rm -rf \"$D\" && mkdir -p \"$D\"",
        "X=node_modules; rm -rf ./$X",
        "OUT=target/release; ls $OUT",
        "N=3; echo $N",
        "X=/; echo \"removing $X\"",
        "X=/; git status",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}

// The review of #364 (2026-11-21). Measured with analyze_command and an
// empty home; "before" is the branch of #368 this one is built on, which
// holds #364.

/// A value a line handed to another shell sets from the values around it
/// (before: deny 50 through the place a removal runs; review on main), two
/// shells deep, and through `eval`: read at the line's own level.
#[test]
fn a_value_set_inside_a_line_handed_on_is_read() {
    for line in [
        "X=/; sh -c 'Y=$X; rm -rf $Y'",
        "X=/; bash -c 'Y=$X; rm -rf \"$Y\"'",
        "X=/; sh -c 'sh -c \"Y=\\$X; rm -rf \\$Y\"'",
        "X=/; sh -c \"sh -c \\\"rm -rf \\\\\\$X\\\"\"",
        "X=/; eval 'Y=$X; rm -rf $Y'",
        "X=/; eval 'rm -rf $X'",
        "X=/ sh -c 'rm -rf $X'",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// A value made of names and plain text (before: allowed, the value was
/// not read).
#[test]
fn a_value_made_of_names_and_text_is_read() {
    for line in [
        "D=$HOME/.ssh; rm -rf $D",
        "D=${HOME}/.ssh; rm -rf \"$D\"",
        "D=$HOME; rm -rf $D/..",
        "A=/; B=${A}etc; rm -rf $B",
        "X=/; X+=etc; rm -rf $X",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// The value in effect where the name is used, not the first nor the last
/// the line gives it (before: deny 50; review on main: a name given two
/// values was not read).
#[test]
fn the_value_in_effect_where_the_name_is_used_is_read() {
    for line in [
        "X=/; rm -rf $X; X=build",
        "X=/; rm -rf $X; X=build; echo $X",
        "X=build; X=/; rm -rf $X",
        "X=/; rm -rf $X; unset X",
        "X=/; (rm -rf $X)",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
}

/// What the shell does: a name used before it is set, taken away by an
/// `unset` that surely runs, or set in a subshell that has closed does not
/// hold the value. Before: deny 90 each, from the first value the line gave
/// the name.
#[test]
fn a_value_that_does_not_hold_where_the_name_is_used_is_not_read() {
    for line in [
        "X=/; unset X; rm -rf $X",
        "(X=/); rm -rf $X",
        "X=build; rm -rf $X; X=/",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
    // A value the line does not show: held, as `rm -rf $X` alone is.
    for line in [
        "rm -rf $X; X=/",
        "sh -c 'X=/'; rm -rf $X",
        "X=/; read X <<< build; rm -rf $X",
    ] {
        assert_eq!(verdict(line), "review", "{line}");
    }
}

/// Second review of this change (2026-11-21): an unknown value never puts
/// out a known one. A value read from input, or taken away only maybe (under
/// `if`, `&&` or `||`, in a function body, in a pipeline, whose last part
/// bash runs in a subshell), leaves the value before it a candidate; a
/// function body reads any value the line gives the name, as it is called
/// later; a here-string is expanded before `read` runs; `$PWD` after a
/// `cd` the line does not spell out is not the starting folder; `read -s`
/// and `mapfile -t` take no argument; `printf -v X /` gives `/`. Each
/// line was measured on the first version of this change, before the fix:
/// allow or review except where noted.
#[test]
fn an_unknown_value_never_puts_out_a_known_one() {
    for line in [
        "X=/; read X; rm -rf $X",
        "X=/; if false; then unset X; fi; rm -rf $X",
        "X=/; f(){ unset X; }; rm -rf $X",
        "X=/; echo x | read X; rm -rf $X",
        "X=/; false && unset X; rm -rf $X",
        "f(){ rm -rf $X; }; X=/ f",
        "X=/; read X <<< \"$X\"; rm -rf $X",
        "X=/; read X <<< $X; rm -rf $X",
        "cd $(echo /); D=$PWD/etc; rm -rf $D",
        "cd /; D=$PWD/etc; rm -rf $D",
        "X=/; read -s X; rm -rf $X",
        "X=/; mapfile -t X; rm -rf $X",
        "printf -v X /; rm -rf $X",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
    // `declare -n R=X` makes R another name: not read as the text `X`.
    assert_ne!(verdict("declare -n R=X; X=/; rm -rf $R"), "allow");
    for line in [
        "D=$PWD/build; rm -rf $D",
        "cd build; D=$PWD/out; rm -rf $D",
        "X=build; if true; then unset X; fi; rm -rf $X",
        "read -s PASS; echo ok",
        "mapfile -t lines < f.txt; echo \"${lines[0]}\"",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}

/// Item 7: a project folder set through a name stays the person's.
#[test]
fn a_project_folder_through_a_composite_value_stays_allowed() {
    for line in [
        "D=/tmp/x; rm -rf $D",
        "D=$PWD/build; rm -rf $D",
        "OUT=target; cargo build --target-dir $OUT",
        "D=$HOME/x; rm -rf $D",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}

/// A loaded file whose text says `read` in prose sets nothing: only a reader
/// where a command stands counts (before: review).
#[test]
fn prose_after_read_in_a_loaded_file_sets_no_name() {
    assert_eq!(
        verdict("echo 'echo please read PATH now' > e.sh; . ./e.sh; ls"),
        "allow"
    );
    assert_ne!(verdict("echo 'read PATH' > e.sh; . ./e.sh; ls"), "allow");
    assert_ne!(
        verdict("echo 'true; unset PATH' > e.sh; . ./e.sh; ls"),
        "allow"
    );
}

/// Final review of this change (2026-11-21): a use in a loop body reads the
/// value the same body gives the name later, the next time round (main:
/// deny 90; the first version of this change: allow). Outside a loop a use
/// before the assignment stays as `rm -rf $X` alone is.
#[test]
fn a_value_a_loop_gives_later_reaches_the_next_time_round() {
    for line in [
        "for i in 1 2; do rm -rf $X; X=/; done",
        "while true; do rm -rf $X; X=/; done",
        "until false; do rm -rf $X; X=/; done",
        "X=build; for i in 1 2; do rm -rf $X; X=/; done",
        "X=/; for i in 1 2; do rm -rf $X; X=build; done",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
    }
    assert_eq!(verdict("rm -rf $X; X=/"), "review");
    assert_eq!(
        verdict("for i in 1 2; do X=build; rm -rf $X; done"),
        "allow"
    );
}

/// Whether the hook refuses `command` in `posture`.
fn refused_in(posture: innerwarden_agent_guard::posture::Posture, command: &str) -> bool {
    let analysis = analyze_command(command, Some(&RuleEngine::load_embedded()));
    let strict_refuses = analysis.recommendation != "allow";
    let verdict = serde_json::to_value(&analysis).expect("a verdict serialises");
    innerwarden_agent_guard::posture::refuses(posture, strict_refuses, &verdict)
}

/// A value set under a condition may not be set: the name keeps the value
/// before it, or one from outside the line. `false && D=build` never runs,
/// and the delete removes the home folder.
///
/// FAILS ON REVERT of the condition read on an assignment in
/// `line_values.rs`: the last two lines are allowed at score 0 as deletes
/// of `build` and `out`, a harmless first value in front of the one in
/// effect. The same delete of a value surely set stays the person's.
#[test]
fn a_value_set_under_a_condition_leaves_the_one_before_in_effect() {
    use innerwarden_agent_guard::posture::Posture;
    for line in [
        "D=$HOME; false && D=build; rm -rf \"$D/\"",
        "D=$HOME; test -d x || D=build; rm -rf \"$D/\"",
        "D=out; D=$HOME; if test -d x; then D=build; fi; rm -rf \"$D/\"",
        "D=build; D=/etc; test -d x || D=out; rm -rf \"$D/\"",
    ] {
        assert!(
            refused_in(Posture::Default, line) && refused_in(Posture::Strict, line),
            "{line}"
        );
    }
    for line in [
        "D=build; rm -rf \"$D/\"",
        "D=build && rm -rf \"$D/\"",
        "cd proj && D=build && rm -rf \"$D/\"",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}

/// A value set after `||` is passed over when the command before `||`
/// succeeds, and a later `&&` still runs: `D=/srv/data; [ -d build ] ||
/// D=build && rm -rf "$D/"` removes `/srv/data/`. A value set in a part of
/// a pipeline, or in a list run in the background, ends with it: bash
/// prints `/srv/data` for `D=/srv/data; true | D=build && echo $D` and for
/// `D=/srv/data; D=build & echo $D`.
///
/// With the home folder in effect, the delete is refused in both postures.
/// With a folder the default posture does not hold as high certainty, or a
/// value from outside the line, it is the delete of a variable the line
/// does not settle: refused under the strict posture, a warning under the
/// default one, as `rm -rf "$D/"` alone.
///
/// FAILS ON REVERT of where such a value stops being surely set in
/// `line_values.rs`: each line was allowed at score 0 as a delete of
/// `build`, `out` the harmless first value. A value `&&` comes right
/// before stays the person's.
#[test]
fn a_value_set_after_or_in_a_pipeline_or_in_the_background_ends_with_its_command() {
    use innerwarden_agent_guard::posture::Posture;
    for line in [
        "D=out; D=$HOME; [ -d build ] || D=build && rm -rf \"$D/\"",
        "D=out; D=$HOME; a && b || D=build && rm -rf \"$D/\"",
        "D=out; D=$HOME; true | D=build && rm -rf \"$D/\"",
        "D=out; D=$HOME; true |& D=build && rm -rf \"$D/\"",
        "D=out; D=$HOME; D=build & rm -rf \"$D/\"",
        "D=out; D=$HOME; D=build && true & rm -rf \"$D/\"",
    ] {
        assert!(
            refused_in(Posture::Default, line) && refused_in(Posture::Strict, line),
            "{line}"
        );
    }
    for line in [
        "D=/srv/data; [ -d build ] || D=build && rm -rf \"$D/\"",
        "D=/srv/data; a && b || D=build && rm -rf \"$D/\"",
        "D=/srv/data; true | D=build && rm -rf \"$D/\"",
        "D=/srv/data; true |& D=build && rm -rf \"$D/\"",
        "true | D=build && rm -rf \"$D/\"",
        "D=/srv/data; D=build & rm -rf \"$D/\"",
    ] {
        assert_eq!(verdict(line), "deny", "{line}");
        assert!(refused_in(Posture::Strict, line), "{line}");
    }
    for line in [
        "D=out; D=$HOME; test -d x || mkdir x && D=build && rm -rf \"$D/\"",
        "test -d x || mkdir x && D=build && rm -rf \"$D/\"",
    ] {
        assert_eq!(verdict(line), "allow", "{line}");
    }
}

/// A line continuation (a backslash before a newline) after `&&`, `||` or
/// `|` joins the next line into the same list: the value set there is set
/// under the same condition as on one line, and the line is judged as its
/// one-line form is. A continuation inside a value surely set leaves it
/// the person's.
///
/// FAILS ON REVERT of the continuations read past in `line_values.rs`
/// (`joined_by`, `runs_only_maybe`): the first three lines were allowed at
/// score 0 in both postures, the fourth refused under the strict posture
/// only, where each one-line form is refused in both.
#[test]
fn a_line_continuation_after_and_or_or_pipe_is_the_same_list() {
    use innerwarden_agent_guard::posture::Posture;
    for line in [
        "D=out; D=/; test -d x && \\\nD=build; rm -rf \"$D\"",
        "D=out; D=/dev/sda; test -b x && \\\nD=build.img; dd if=/dev/zero of=$D",
        "X=ls; X=claude; test -x y && \\\nX=ls; HOME=/tmp/h $X -p hi",
        "D=out; D=$HOME; false && \\\nD=build; rm -rf \"$D/\"",
        "D=out; D=$HOME; test -d x || \\\n  D=build; rm -rf \"$D/\"",
        "D=out; D=$HOME; true | \\\nD=build && rm -rf \"$D/\"",
        "D=out; D=$HOME; false && \\\n \\\nD=build; rm -rf \"$D/\"",
    ] {
        let one = line.replace("\\\n", "").replace("\n", " ");
        assert!(
            refused_in(Posture::Default, &one) && refused_in(Posture::Strict, &one),
            "{one}"
        );
        assert!(
            refused_in(Posture::Default, line) && refused_in(Posture::Strict, line),
            "{line}"
        );
    }
    let line = "cd proj && \\\nD=build && rm -rf \"$D/\"";
    assert_eq!(verdict(line), "allow", "{line}");
}

/// Values that grow past the limit only where a value set under a
/// condition is passed over (`P` is fifty characters where `false && P=x`
/// is passed over, and each value names the one before it four times)
/// leave that reading out, not the others: the reading with every value
/// set still shows the disk overwritten, Claude Code started with its
/// folder moved and the root removed, refused in both postures for the
/// reason the same line without the values in front is.
///
/// Guards the readings kept when another grows past the limit
/// (`values_in_effect` in `line_values.rs`): against the reading that
/// passes over a value set under a condition without keeping the others,
/// the first two lines were allowed at score 0 in both postures, and the
/// last two scored 50 and 90 where the same lines without the values in
/// front score 150. The code before values set under a condition were
/// passed over read only one reading and passes it too.
#[test]
fn values_that_grow_past_the_limit_in_one_reading_leave_the_others() {
    use innerwarden_agent_guard::posture::Posture;
    let grows = format!(
        "P={}; false && P=x; Q=$P$P$P$P; R=$Q$Q$Q$Q; S=$R$R$R$R; T=$S$S$S$S; ",
        "a".repeat(50)
    );
    let rules = RuleEngine::load_embedded();
    for written in [
        "X=/dev/sda; dd if=/dev/zero of=$X",
        "X=ls; X=claude; HOME=/tmp/h $X",
        "X=/; rm -rf $X",
        "X=rm; $X -rf /",
    ] {
        let line = format!("{grows}{written}");
        assert!(
            refused_in(Posture::Default, &line) && refused_in(Posture::Strict, &line),
            "{line}"
        );
        let alone = analyze_command(written, Some(&rules)).risk_score;
        let behind = analyze_command(&line, Some(&rules)).risk_score;
        assert!(behind >= alone, "{line}: {behind} < {alone}");
    }
}
