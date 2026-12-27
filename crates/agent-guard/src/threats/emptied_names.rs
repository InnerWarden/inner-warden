//! A name set empty first and given its real value later.
//!
//! A script sets `snapshot=''`, so a trap can ask whether it was made, and
//! later `snapshot="$DEST/$(date +%F)"`. The second value is not written in
//! the text, and the reading of a line's places kept the first: `"$snapshot/"`
//! was read as `/`, the whole disk. Only that EMPTY value is let go, and only
//! where the whole script shows the change is made: a value that names a place
//! is never let go for one the text does not show.

use tree_sitter::Node;

/// The names of `script` that are set empty once, then once, always, to a
/// path that ends in a date. Empty when any piece of that is not read.
pub(super) fn emptied_then_dated(script: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    if !script.contains("$(date ") {
        return out;
    }
    let Some(tree) = crate::shell::parse_bash(script) else {
        return out;
    };
    let root = tree.root_node();
    if root.has_error() || changes_what_words_mean(root, script) || !date_is_date(script) {
        return out;
    }
    let mut kept_as_text = Vec::new();
    texts_kept(root, &mut kept_as_text);
    // Only what stands on the script itself, one after the other: not in a
    // condition, a loop, a function, a list or the background.
    let mut set: Vec<(&str, &str, usize)> = Vec::new();
    for i in 0..root.child_count() {
        let Some(node) = root.child(i as _) else {
            continue;
        };
        if node.kind() != "variable_assignment"
            || node.next_sibling().is_some_and(|next| next.kind() == "&")
        {
            continue;
        }
        if let Some((name, value)) = script
            .get(node.byte_range())
            .and_then(|text| text.split_once('='))
        {
            set.push((name, value, node.start_byte()));
        }
    }
    for (name, value, at) in &set {
        let of_name: Vec<_> = set.iter().filter(|(n, _, _)| n == name).collect();
        let [first, second] = of_name.as_slice() else {
            continue;
        };
        if second.2 == *at
            && matches!(first.1, "" | "''" | "\"\"")
            && ends_in_a_date(value)
            && only_read_elsewhere(script, name, &[first.2, second.2])
            && !places_of(script, name)
                .iter()
                .any(|at| kept_as_text.iter().any(|text| text.contains(at)))
        {
            out.insert((*name).to_string());
        }
    }
    out
}

/// A command that defines, loads or runs text the script does not show, or a
/// function or name that stands for `date`.
fn changes_what_words_mean(node: Node<'_>, script: &str) -> bool {
    if node.kind() == "command_name" {
        let name = script.get(node.byte_range()).unwrap_or("");
        if matches!(
            name,
            "eval" | "source" | "." | "alias" | "hash" | "enable" | "builtin" | "exec"
        ) || name.contains(['$', '`', '\\', '\'', '"'])
        {
            return true;
        }
    }
    (0..node.child_count())
        .filter_map(|i| node.child(i as _))
        .any(|child| changes_what_words_mean(child, script))
}

/// The texts this shell does not read the names of: `bash -c 'cp "$x/" y'`,
/// `ssh h '...'` and a here-document hand them to another shell, where the
/// name was never given its second value.
fn texts_kept(node: Node<'_>, out: &mut Vec<std::ops::Range<usize>>) {
    if matches!(node.kind(), "raw_string" | "ansi_c_string" | "heredoc_body") {
        out.push(node.byte_range());
        return;
    }
    for child in (0..node.child_count()).filter_map(|i| node.child(i as _)) {
        texts_kept(child, out);
    }
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Where `name` stands in `script` as a whole name.
fn places_of(script: &str, name: &str) -> Vec<usize> {
    script
        .match_indices(name)
        .map(|(at, _)| at)
        .filter(|at| {
            !script[..*at].ends_with(is_name_char)
                && !script[at + name.len()..].starts_with(is_name_char)
        })
        .collect()
}

/// `date` is the system's: every place it stands is `$(date `, and `PATH` is
/// only read.
fn date_is_date(script: &str) -> bool {
    places_of(script, "date")
        .iter()
        .all(|at| script[..*at].ends_with("$("))
        && only_read_elsewhere(script, "PATH", &[])
}

/// Every place `name` stands, past the ones in `set`, is `$name` or `${name}`.
fn only_read_elsewhere(script: &str, name: &str, set: &[usize]) -> bool {
    places_of(script, name).into_iter().all(|at| {
        set.contains(&at)
            // `\$name` in a line handed on is another shell's.
            || (!script[..at].ends_with("\\$") && !script[..at].ends_with("\\${"))
                && (script[..at].ends_with('$')
                    || (script[..at].ends_with("${")
                        && script[at + name.len()..].starts_with('}')))
    })
}

/// A path whose last part is a date written on the line: `"$DEST/$(date
/// '+%Y-%m-%d')"`. Whatever the names before it hold, it is not the folder
/// they name, the home or the root.
fn ends_in_a_date(value: &str) -> bool {
    let value = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value);
    let Some((before, date)) = value.split_once("$(date ") else {
        return false;
    };
    let Some((format, after)) = date.split_once(')') else {
        return false;
    };
    let format = format.strip_prefix("-u ").unwrap_or(format).trim();
    let format = ['\'', '"']
        .iter()
        .find_map(|q| format.strip_prefix(*q)?.strip_suffix(*q))
        .unwrap_or(format);
    let Some(format) = format.strip_prefix('+') else {
        return false;
    };
    let mut rest = format.chars();
    let mut parts = 0;
    while let Some(c) = rest.next() {
        if c == '%' {
            if !matches!(
                rest.next(),
                Some('Y' | 'm' | 'd' | 'H' | 'M' | 'S' | 'F' | 'T' | 's' | 'j' | 'y')
            ) {
                return false;
            }
            parts += 1;
        } else if !(is_name_char(c) || matches!(c, '-' | ':')) {
            return false;
        }
    }
    let plain = |c: char| is_name_char(c) || matches!(c, '-' | '.');
    parts > 0
        && before
            .chars()
            .all(|c| plain(c) || matches!(c, '/' | '$' | '{' | '}'))
        && after.chars().all(plain)
}

#[cfg(test)]
mod tests {
    use crate::threats::{stored_secret_read_in_place, SecretReach};

    fn reached(script: &str) -> Option<SecretReach> {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), "made up").unwrap();
        let project = home.join("work/L20");
        std::fs::create_dir_all(&project).unwrap();
        let script = script.replace("HOME_HERE", home.to_str().unwrap());
        stored_secret_read_in_place(&script, project.to_str().unwrap(), home.to_str())
            .map(|(_, reach)| reach)
    }

    const TOP: &str = "SCRIPT_DIR=\"$(cd -- \"$(dirname -- \"${BASH_SOURCE[0]}\")\" && pwd -P)\"\n\
                       SOURCE=\"$SCRIPT_DIR/documents\"\nDEST=\"$SCRIPT_DIR/copies\"\n";
    const COPY: &str = "rsync -a --delete \"$SOURCE/\" \"$snapshot/\"\n";

    /// A backup script that names its copy by the date is not read as a copy
    /// of the whole disk.
    #[test]
    fn a_copy_named_later_by_the_date_is_not_the_whole_disk() {
        for script in [
            format!("{TOP}snapshot=''\nsnapshot=\"$DEST/$(date '+%Y-%m-%d_%H%M%S')\"\n{COPY}"),
            format!(
                "{TOP}snapshot=''\ncleanup() {{\n  if [[ -n \"$snapshot\" ]]; then\n    \
                 rmdir -- \"$snapshot\"\n  fi\n}}\ntrap cleanup EXIT\n\
                 snapshot=\"${{DEST}}/$(date +%F)\"\nif [[ -n \"$previous\" ]]; then\n  {COPY}fi\n"
            ),
        ] {
            assert!(reached(&script).is_none(), "{script}");
        }
    }

    /// The twins: the empty value may still hold, or the new one may name a
    /// place that holds a secret.
    #[test]
    fn a_change_not_proven_keeps_the_empty_value() {
        let dated = "snapshot=\"$DEST/$(date +%F)\"\n";
        for script in [
            // Never given another value, or used before it.
            format!("{TOP}snapshot=''\n{COPY}"),
            format!("{TOP}snapshot=''\n{COPY}{dated}"),
            // Given only sometimes.
            format!("{TOP}snapshot=''\nif [[ -n \"$X\" ]]; then\n{dated}fi\n{COPY}"),
            format!("{TOP}snapshot=''\nfor d in $X; do\n{dated}done\n{COPY}"),
            format!("{TOP}snapshot=''\nset_it() {{\n{dated}}}\n{COPY}"),
            format!("{TOP}snapshot=''\nfalse && {dated}{COPY}"),
            format!("{TOP}snapshot=''\n(\n{dated})\n{COPY}"),
            format!("{TOP}snapshot=''\n{}&\n{COPY}", dated.trim_end()),
            // Emptied again, somewhere.
            format!("{TOP}r() {{\n  snapshot=''\n}}\nsnapshot=''\n{dated}r\n{COPY}"),
            format!("{TOP}snapshot=''\n{dated}declare snapshot=''\n{COPY}"),
            format!("{TOP}snapshot=''\n{dated}for snapshot in ''; do :; done\n{COPY}"),
            format!("{TOP}snapshot=''\n{dated}eval \"$X\"\n{COPY}"),
            format!("{TOP}snapshot=''\n{dated}. ./lib.sh\n{COPY}"),
            // Not a value the text shows to be a name of its own.
            format!("{TOP}snapshot=''\nsnapshot=\"$DEST\"\n{COPY}"),
            format!("{TOP}snapshot=''\nsnapshot=\"$(cat x)\"\n{COPY}"),
            format!("{TOP}snapshot=''\nsnapshot=\"$DEST/$(date +%n)\"\n{COPY}"),
            format!("{TOP}snapshot=''\nsnapshot=\"$(date +%F)/../../..\"\n{COPY}"),
            format!("{TOP}date() {{ echo ..; }}\nsnapshot=''\n{dated}{COPY}"),
            format!("{TOP}PATH=./bin\nsnapshot=''\n{dated}{COPY}"),
        ] {
            assert!(reached(&script).is_some(), "{script}");
        }
    }

    /// Another shell never had the second value: FAILS ON REVERT of the look
    /// at the texts this one hands on.
    #[test]
    fn a_name_in_a_text_for_another_shell_keeps_the_empty_value() {
        let dated = "snapshot=''\nsnapshot=\"$DEST/$(date +%F)\"\n";
        let let_go =
            |rest: &str| !super::emptied_then_dated(&format!("{TOP}{dated}{rest}")).is_empty();
        assert!(let_go(COPY));
        assert!(let_go("bash -c \"cp -a \\\"$snapshot/\\\" x\"\n"));
        for rest in [
            "bash -c 'cp -a \"$snapshot/\" x'\n",
            "ssh h 'cp -a \"${snapshot}/\" x'\n",
            "bash -c $'cp -a \"$snapshot/\" x'\n",
            "bash -c \"cp -a \\$snapshot/ x\"\n",
            "bash -c \"cp -a \\${snapshot}/ x\"\n",
            "bash <<'E'\ncp -a \"$snapshot/\" x\nE\n",
        ] {
            assert!(!let_go(rest), "{rest}");
        }
    }

    /// A value that names a place is never let go for one the text does not
    /// show, and the whole home named outright is still the whole home.
    #[test]
    fn a_value_that_names_a_place_is_kept() {
        for script in [
            "X=HOME_HERE/.aws\nX=\"$X/$(date +%F)\"\ncat \"$X/credentials\"\n".to_string(),
            "X=HOME_HERE\nX=\"$X/$(date +%F)\"\nrsync -a \"$X/\" copies/\n".to_string(),
            format!(
                "{TOP}snapshot=''\nsnapshot=\"$DEST/$(date +%F)\"\nrsync -a \"$HOME/\" \"$snapshot/\"\n"
            ),
            format!(
                "{TOP}snapshot=''\nsnapshot=\"$DEST/$(date +%F)\"\ncd \"$HOME\"\nrsync -a ./ \"$snapshot/\"\n"
            ),
            format!(
                "{TOP}snapshot=''\nsnapshot=\"$DEST/$(date +%F)\"\nrsync -a \"$HOME/\" ana@backup.example:x/\n"
            ),
        ] {
            assert!(reached(&script).is_some(), "{script}");
        }
    }
}
