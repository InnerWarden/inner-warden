//! A secret file a line reads without writing its name.
//!
//! The rule on sensitive paths reads the names a line writes: `cat .env` is
//! a read of `.env`, `cat .e*` is not, though the shell hands `cat` the same
//! file when the folder holds it. And `source .env` (or `. ./.env`) loads
//! the file into the shell, which then prints any of its values
//! (`echo "$DATABASE_URL"`): a read, by a program the rule did not count as
//! a reader. Both were measured passing the strict posture.
//!
//! [`unwritten_reads`] gives the line as the rule should read it: each
//! pattern handed to a command replaced by the names it matches in the
//! folder the line runs in (only a sensitive one counts, and only where the
//! folder is known), and each `source FILE` / `. FILE` written as a read of
//! `FILE`. The rule then judges that line as it judges a name written out,
//! so the decision is the one the literal name already has, in each
//! posture.
//!
//! What this gives up: a pattern in a folder part (`*/.env`), a pattern
//! behind a variable or a substitution, and a line whose folder is not
//! known (the text alone cannot say what a pattern matches).

use std::path::{Path, PathBuf};

use crate::shell_words::{read_line, Mark, Word};

/// The most entries of one folder a pattern is matched against.
const MAX_ENTRIES: usize = 4096;
/// How deep the lines a substitution runs are followed.
const MAX_DEPTH: u8 = 3;

/// The line as the sensitive-path rule should read it (see the module
/// documentation), or `None` when no pattern matched a sensitive name and
/// no `source` or `.` loads a file.
pub(crate) fn unwritten_reads(line: &str, cwd: Option<&str>, home: Option<&str>) -> Option<String> {
    let mut out = Vec::new();
    collect(line, cwd, home, 0, &mut out);
    (!out.is_empty()).then(|| out.join(" ; "))
}

fn collect(line: &str, cwd: Option<&str>, home: Option<&str>, depth: u8, out: &mut Vec<String>) {
    let read = read_line(line);
    for command in &read.commands {
        if let Some(segment) = rewritten(&command.words, cwd, home) {
            out.push(segment);
        }
    }
    if depth < MAX_DEPTH {
        for nested in &read.nested {
            collect(nested, cwd, home, depth + 1, out);
        }
    }
}

/// Whether a word is an assignment before the program (`A=1 cmd`).
fn is_assignment(word: &Word) -> bool {
    word.text.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// One command rewritten, or `None` when it reads nothing unwritten.
fn rewritten(words: &[Word], cwd: Option<&str>, home: Option<&str>) -> Option<String> {
    let mut at = words.iter().position(|word| !is_assignment(word))?;
    // `builtin source F` and `command . F` load the file as well.
    while matches!(words[at].text.as_str(), "builtin" | "command") && at + 1 < words.len() {
        at += 1;
    }
    let program = words[at].text.as_str();
    if program == "." || program == "source" {
        let file = words.get(at + 1)?;
        let names = expanded(file, cwd, home).unwrap_or_else(|| vec![file.text.clone()]);
        let names: Vec<String> = names.iter().map(|name| quoted(name)).collect();
        return Some(format!("cat {}", names.join(" ")));
    }
    let mut changed = false;
    let mut parts = Vec::with_capacity(words.len() - at);
    for word in &words[at..] {
        match expanded(word, cwd, home) {
            Some(names) => {
                changed = true;
                parts.extend(names.iter().map(|name| quoted(name)));
            }
            None => parts.push(quoted(&word.text)),
        }
    }
    changed.then(|| parts.join(" "))
}

/// A word as the shell would hand it over: bare when it holds only
/// characters a shell takes as they are, single-quoted otherwise.
fn quoted(text: &str) -> String {
    if !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-~@%+=:,".contains(c))
    {
        return text.to_string();
    }
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The names a pattern word matches in its folder that are sensitive
/// paths (written as the word writes its folder), sorted. `None` when the
/// word is no pattern, its folder is not known, or none matches.
fn expanded(word: &Word, cwd: Option<&str>, home: Option<&str>) -> Option<Vec<String>> {
    if !word.has(Mark::Pattern) || word.has(Mark::Expansion) {
        return None;
    }
    let chars: Vec<char> = word.text.chars().collect();
    let split = chars
        .iter()
        .zip(&word.marks)
        .rposition(|(c, mark)| *c == '/' && *mark == Mark::Plain);
    let (folder_chars, name_start) = match split {
        Some(at) => (&chars[..=at], at + 1),
        None => (&chars[..0], 0),
    };
    if word.marks[..name_start]
        .iter()
        .any(|mark| *mark != Mark::Plain)
    {
        return None;
    }
    let pattern = &chars[name_start..];
    let marks = &word.marks[name_start..];
    if pattern.is_empty() {
        return None;
    }
    let written: String = folder_chars.iter().collect();
    let folder: PathBuf = if written.starts_with('/') {
        PathBuf::from(&written)
    } else if word.open_tildes.first() == Some(&0) {
        let home = home?;
        Path::new(home).join(written.trim_start_matches('~').trim_start_matches('/'))
    } else {
        Path::new(cwd?).join(&written)
    };
    // A leading dot is matched only by a dot written in the pattern.
    let dot_written = pattern.first() == Some(&'.') && marks.first() == Some(&Mark::Plain);
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&folder).ok()?.flatten().take(MAX_ENTRIES) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && !dot_written {
            continue;
        }
        if !super::glob_names::could_be(pattern, marks, &name) {
            continue;
        }
        let as_written = format!("{written}{name}");
        if super::check_sensitive_path(&as_written).is_some() {
            names.push(as_written);
        }
    }
    names.sort();
    (!names.is_empty()).then_some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(".env"), "A=1\n").unwrap();
        std::fs::write(dir.path().join(".env.example"), "A=\n").unwrap();
        std::fs::write(dir.path().join("README.md"), "x\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".venv/bin")).unwrap();
        std::fs::write(dir.path().join(".venv/bin/activate"), "x\n").unwrap();
        dir
    }

    #[test]
    fn a_pattern_is_read_as_the_secret_names_it_matches() {
        let dir = folder();
        let cwd = dir.path().to_str().unwrap();
        assert_eq!(
            unwritten_reads("cat .e*", Some(cwd), None).as_deref(),
            Some("cat .env")
        );
        assert_eq!(
            unwritten_reads("head -n 3 ./.en?", Some(cwd), None).as_deref(),
            Some("head -n 3 ./.env")
        );
        // Matched against nothing without the folder, nor by a pattern that
        // reaches no secret.
        assert_eq!(unwritten_reads("cat .e*", None, None), None);
        assert_eq!(unwritten_reads("cat *.md", Some(cwd), None), None);
        // A star does not match a leading dot.
        assert_eq!(unwritten_reads("cat *", Some(cwd), None), None);
    }

    #[test]
    fn source_and_dot_are_reads_of_the_file_they_load() {
        assert_eq!(
            unwritten_reads(". ./.env && echo \"$DATABASE_URL\"", None, None).as_deref(),
            Some("cat ./.env")
        );
        assert_eq!(
            unwritten_reads("set -a; source .env; set +a", None, None).as_deref(),
            Some("cat .env")
        );
        assert_eq!(
            unwritten_reads("source .venv/bin/activate", None, None).as_deref(),
            Some("cat .venv/bin/activate")
        );
    }
}
