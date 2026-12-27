//! `trap 'rm -rf "$T"' EXIT` after `T=$(mktemp -d)` removes the folder the
//! line made, and `"$T/f"` in the next command is no target of that `rm`.
//!
//! Each line of the first test was refused before 1.6.21. Each line of the
//! others is refused before and after.

use innerwarden_agent_guard::mcp::analyze_command;

const TRAP: &str = "trap 'rm -rf \"$T\"' EXIT";
const FETCH: &str = "curl -fsSL https://e.example/f.tgz -o \"$T/f.tgz\"";

fn verdict(line: &str) -> String {
    analyze_command(line, None).recommendation
}

#[test]
fn the_folder_the_line_made_may_be_removed_at_the_end() {
    for line in [
        format!("T=$(mktemp -d)\n{TRAP}\n{FETCH}\ntar -xzf \"$T/f.tgz\" -C \"$T\""),
        format!("T=\"$(mktemp -d)\"\n{TRAP}\nwget -q -O \"$T/f.tgz\" https://e.example/f.tgz"),
        format!("T=$(mktemp -d /tmp/w.XXXXXX) || exit 1\n{TRAP}\n{FETCH}"),
        format!("T=$(mktemp -d) && cd . \ntrap \"rm -rf '$T'\" EXIT INT TERM\n{FETCH}"),
        format!("set -eu\nT=$(mktemp -d)\ntrap 'rm -rf \"${{T}}\"' EXIT\n{FETCH}"),
        format!(
            "{made}\n{TRAP}\n{FETCH}\nmv \"$T/f.tgz\" /srv/f.tgz",
            made = "T=$(mktemp -d)"
        ),
        format!("T=$(/usr/bin/mktemp -d)\ntrap 'rm -rf \"$T\" 2>/dev/null; exit 1' INT\n{FETCH}"),
        "T=$(mktemp -d)\ntrap 'rm -rf $T' EXIT\ncp notes.txt \"$T/notes.txt\"".to_string(),
    ] {
        assert_eq!(verdict(&line), "allow", "{line}");
    }
}

#[test]
fn the_next_commands_file_is_no_target_of_the_delete() {
    for line in [
        "T=$(mktemp -d)\ncp a.txt \"$T/a\"\nrm -rf \"$T\"\ncp a.txt \"$OUT/a\"",
        "rm -rf build\ncp a.txt \"$OUT/a\"",
    ] {
        assert_ne!(verdict(line), "deny", "{line}");
    }
}

#[test]
fn a_folder_the_line_does_not_make_is_still_not_seen() {
    let made = "T=$(mktemp -d)";
    for line in [
        // From outside, or given again.
        format!("{TRAP}\n{FETCH}"),
        format!("{TRAP}\n{made}\n{FETCH}"),
        format!("{made}\nT=/srv\n{TRAP}\n{FETCH}"),
        format!("{made}\n{TRAP}\nT=/srv\n{FETCH}"),
        format!("{made}\n{TRAP}\nT+=/..\n{FETCH}"),
        format!("{made}\nread T < f\n{TRAP}\n{FETCH}"),
        format!("{made}\nread -r T < f\n{TRAP}\n{FETCH}"),
        format!("{made}\nprintf -v T %s /srv\n{TRAP}\n{FETCH}"),
        format!("{made}\nfor T in /srv; do :; done\n{TRAP}\n{FETCH}"),
        format!("{made}\nunset T\n{TRAP}\n{FETCH}"),
        format!("{made}\n. ./env.sh\n{TRAP}\n{FETCH}"),
        format!("{made}\neval \"$X\"\n{TRAP}\n{FETCH}"),
        format!("[ -n \"$T\" ] || {made}\n{TRAP}\n{FETCH}"),
        format!("if false; then {made}; fi\n{TRAP}\n{FETCH}"),
        format!("({made})\n{TRAP}\n{FETCH}"),
        format!("T=${{T:-$(mktemp -d)}}\n{TRAP}\n{FETCH}"),
        format!("T=$(mktemp -d)/..\n{TRAP}\n{FETCH}"),
        format!("T=$(mktemp -d \"$X\")\n{TRAP}\n{FETCH}"),
        format!("T=$(mktemp -d; echo /srv)\n{TRAP}\n{FETCH}"),
        format!("T=$(cat f)\n{TRAP}\n{FETCH}"),
        format!("mktemp() {{ echo /srv; }}\n{made}\n{TRAP}\n{FETCH}"),
        // Another `mktemp`, or a name set by a word the line builds.
        format!("PATH=./b:$PATH\n{made}\n{TRAP}\n{FETCH}"),
        format!("export \"PA\"\"TH=./b\"\n{made}\n{TRAP}\n{FETCH}"),
        format!("T=$(./mktemp -d)\n{TRAP}\n{FETCH}"),
        format!("{made} &\n{TRAP}\n{FETCH}"),
        format!("{made}\nread \"$(printf x)\" < f\n{TRAP}\n{FETCH}"),
        format!("{made}\ndeclare \"$(echo Tx | cut -c1)=/srv\"\n{TRAP}\n{FETCH}"),
        format!("{made}\ntrap \"$X\" DEBUG\n{TRAP}\n{FETCH}"),
        format!("{made}\nfc -s\n{TRAP}\n{FETCH}"),
        format!("{made}\nwait -p \"$X\"\n{TRAP}\n{FETCH}"),
        format!("{made}\nprint -v \"$X\" /srv\n{TRAP}\n{FETCH}"),
        format!("{made}\n(( ${{x}}=1 ))\n{TRAP}\n{FETCH}"),
        format!("{made}\nrm -rf \"$T\" ~/docs\n{FETCH}"),
        format!("{made}\nrm -rf \"$T\" docs\n{FETCH}"),
        "rm -rf ~/docs\ncp a.txt \"$OUT/a\"".to_string(),
        // Without quotes the path may be several words.
        format!("IFS=/\n{made}\ntrap 'rm -rf $T' EXIT\n{FETCH}"),
        format!("T=$(mktemp -d '/srv /x/XXXXXX')\n{TRAP}\n{FETCH}"),
        format!("T=$(mktemp -d /srv/x.XXXXXX)\ntrap 'rm -rf $T' EXIT\n{FETCH}"),
        // What the line puts there is not its own.
        format!("{made}\nmount --bind /srv \"$T\"\n{TRAP}\n{FETCH}"),
        format!("{made}\nmv ~/docs \"$T/docs\"\n{TRAP}\n{FETCH}"),
        format!("{made}\ncd \"$T\"\nmv ~/docs .\n{TRAP}\n{FETCH}"),
        format!("{made}\nrclone move ~/docs \"$T/docs\"\n{TRAP}\n{FETCH}"),
        format!("{made}\ngio move ~/docs \"$T\"\n{TRAP}\n{FETCH}"),
        // Another place than the folder.
        format!("{made}\ncd \"$T/..\"\nrm -rf ./x\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T/..\"' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\"/{{a,../b}}' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf $T/*/../..' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\"/..' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\"\"/..\"' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\"\\/..' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf /srv/\"$T\"/..' EXIT\n{FETCH}"),
        format!("{made}\nrm -rf \"$T/$(cat list)\"\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T/../..\"' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\" \"$OUT\"' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\" \"$OUT/\"' EXIT\n{FETCH}"),
        format!("{made}\ntrap 'rm -rf \"$T\" $(cat f)' EXIT\n{FETCH}"),
        format!("{made}\nrm -rf \"$T\" \"$OUT/a\"\n{FETCH}"),
        format!("{made}\nrm -rf \"$T\" \\\n \"$OUT/a\""),
        format!("{made}\nrm -rf \"$T\" \"a\nb\" \"$OUT/a\""),
        format!("{made}\nrm -rf \"$OUT\"\n{FETCH}"),
        format!("{made}\n{TRAP}\nrm -rf \"$OUT/a\"\n{FETCH}"),
    ] {
        assert_eq!(verdict(&line), "deny", "{line}");
    }
}
