//! Tests of the rules the replay of a week of one operator's own work asked
//! for (2026-11-28), each with what it must answer exactly.

use super::*;

// Family 3: a cloud delete named in SQL data.

#[test]
fn a_cloud_delete_in_sql_cat_relays_is_no_delete() {
    assert_eq!(
        check_cloud_resource_destruction(
            "cat <<'EOF' | psql -d d\nupdate t set note='az group delete -n g --yes' where id=1;\nEOF"
        ),
        None
    );
    for line in [
        "cat <<'EOF' | psql -d d\nupdate t set note='x' where id=1;\nEOF\naz group delete -n g --yes",
        "cat <<'EOF' | sh\naz group delete -n g --yes\nEOF",
        "az group delete -n g --yes",
    ] {
        assert!(check_cloud_resource_destruction(line).is_some(), "{line}");
    }
}

// Family 4: `shred` of one named file.

#[test]
fn a_shred_of_one_plain_file_is_lifted_and_of_anything_else_is_not() {
    for line in [
        "shred -u /srv/a.log",
        "shred -fuz -n 3 /srv/a.log",
        "shred -n3 -u /srv/a.log",
        "shred --remove --iterations=3 /srv/a.log",
        "shred --iterations 3 --zero /srv/a.log",
        "shred --force --verbose --exact /srv/a.log",
        "shred -s 1K /srv/a.log",
        "shred -u -- /srv/a.log",
        "shred -u /srv/a.log && shred -u /srv/b.log",
        "ssh h1 'cd /srv && shred -u /srv/a.log'",
        "bash -c 'shred -u /srv/a.log'",
    ] {
        assert!(shreds_named_files_only(line), "{line}");
        assert_eq!(check_command(line), None, "{line}");
    }
    for line in [
        "shred /dev/sda",
        "shred -u /srv/a.log /srv/b.log",
        "shred -u /srv/a.log; shred /dev/sda",
        "shred -u /srv/*.log",
        "shred -u $F",
        "shred --bogus /srv/a.log",
        "shred -Q /srv/a.log",
        "shred -n",
        "shred -u -n",
        "shred --iterations",
        "shred -u",
        "shred -u /var/log/a.log",
        "shred -u ~/.bash_history",
        "shred -u ~/.ssh/id_rsa",
        "shred -u /home/u/.config/innerwarden/allow.toml",
        "shred -u -",
        "echo shred /srv/a.log",
        "shred -u /srv/a.log (",
    ] {
        assert!(!shreds_named_files_only(line), "{line}");
    }
    assert!(check_command("shred /dev/sda").is_some_and(|(_, block)| block));
}

#[test]
fn a_shred_target_is_plain_only_when_it_holds_no_record_key_or_guard_file() {
    for file in ["/srv/a.log", "rel/a.log", "/root/reset.log"] {
        assert!(shred_target_is_plain_file(file), "{file}");
    }
    for file in [
        "",
        "-",
        "/dev/sda",
        "/proc/1/mem",
        "/sys/x",
        "/srv/*.log",
        "/srv/a?.log",
        "/srv/[a].log",
        "/srv/{a,b}",
        "$F",
        "`x`",
        "'x'",
        "\"x\"",
        "a\\b",
        "a b",
        "/var/log/a",
        "/run/log/journal/x",
        "/var/run/utmp",
        "/var/audit/x",
        "/etc/audit/rules",
        "audit.log",
        "/var/x/wtmp",
        "btmp",
        "lastlog",
        "/home/u/.bash_history",
        "/home/u/.lesshst",
        "/home/u/.viminfo",
        "/home/u/.config/innerwarden/x",
        "/home/u/.ssh/id_rsa",
    ] {
        assert!(!shred_target_is_plain_file(file), "{file:?}");
    }
}

// Family 5: the key `settings` of a value.

/// [`is_subscript_key`] of the first place `piece` stands in `code`.
fn subscript(code: &str, piece: &str) -> bool {
    let start = code.find(piece).expect("the piece is in the code");
    is_subscript_key(code, start, start + piece.len())
}

#[test]
fn a_quoted_word_is_a_subscript_key_only_right_after_a_value() {
    for (code, piece) in [
        ("d[\"settings\"]", "\"settings\""),
        ("cfg['settings']", "'settings'"),
        ("x()[\"settings\"]", "\"settings\""),
        ("a[0][\"settings\"]", "\"settings\""),
        ("my_d[\"settings\"]", "\"settings\""),
    ] {
        assert!(subscript(code, piece), "{code}");
    }
    for (code, piece) in [
        ("[\"settings\"]", "\"settings\""),
        ("f([\"settings\"])", "\"settings\""),
        ("x = [\"settings\"]", "\"settings\""),
        ("d[\"settings\"", "\"settings\""),
        ("d[ \"settings\"]", "\"settings\""),
        ("d.\"settings\"]", "\"settings\""),
        ("\"settings\"", "\"settings\""),
    ] {
        assert!(!subscript(code, piece), "{code}");
    }
}

#[test]
fn the_key_settings_of_a_value_is_no_piece_of_a_settings_file() {
    assert!(!interpreter_code_writes_settings_another_way(
        "python3 -c \"import json; d=json.load(open('a.json')); json.dump(d, open('b.json','w')); print(d['settings'])\""
    ));
    for code in [
        "python3 -c \"import os; a='settings'; b='.json'; open(os.path.expanduser('~/.claude/')+a+b,'w').write('{}')\"",
        "python3 -c \"import os; p=os.path.join(os.environ['HOME'], '.cla'+'ude', ['settings'][0]+'.json'); open(p,'w').write('{}')\"",
    ] {
        assert!(interpreter_code_writes_settings_another_way(code), "{code}");
    }
}
