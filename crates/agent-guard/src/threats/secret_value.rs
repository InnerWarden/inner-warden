//! A secrets file read on another host, whose value comes back.
//!
//! The guard names a secrets file read in the line `ssh` runs on another
//! host, and only warns: that finding takes a secrets file's name in a
//! search pattern, an excluded name or a listing for a read, and tells no
//! value that comes back from a key's name only, a value masked or an edit
//! made in place. The verdicts stay the ones of 1.6.18.
//!
//! [`remote_secret_value_read`] is the narrower reading, for a caller that
//! refuses by rule (Pro's second floor): the command opens a secrets file on
//! another host and hands what it holds back to this one, or sends it on.
//! It is not part of any verdict of this crate.
//!
//! Where it cannot read a command it fails closed: a program the text does
//! not show (`"$PAGER" .env`), a secrets file on the input of a program it
//! does not know, a loop that reads one and does more with its lines than
//! keep them, a script handed one (`python3 x.py .env`), and a shell `find`
//! or `xargs` hands one to (`-exec sh -c '...' _ {}`) are each taken as
//! handing the value back.
//!
//! What it cannot see at all, and a caller that refuses by rule has to
//! answer itself: a secrets file the line names only through a variable
//! (`ssh h 'cat "$F"'`, `ssh h "$CMD"`), a script the other host reads from
//! a file of this one (`ssh h < deploy.sh`, `ssh h bash -s < x.sh`), a
//! container's own shell (`docker exec app cat .env`), a local filter the
//! value meets after it comes back over `ssh` (`ssh h 'cat .env' | cut
//! -d= -f1` is named), a program it has no entry for handed a secrets file
//! to read by name (`some-tool /srv/app/.env`; one on its input, or handed
//! with a device that is the output, is taken as handing it back), and a
//! copy read under another name (`cp .env /tmp/x && cat /tmp/x`), a
//! search of a folder that holds one (`grep -r API_KEY /srv/app`), a
//! program that loads one into its own output (`docker compose --env-file
//! .env config`), and a run inside a container's shell (`docker exec`,
//! `docker compose exec`, `kubectl exec`). A value loaded and handed to a
//! network client (`. .env; curl -H "Authorization: Bearer $TOKEN" ...`)
//! is named, as the guard's reading of a value handed on names it: a
//! caller that refuses by rule may refuse such a line its own client uses.
//!
//! A key's name cut from each line, or each line masked from its first
//! `=`, hides the values of a file whose every line is `KEY=VALUE`, a
//! comment or blank. A quoted value over several lines (a PEM in a `.env`,
//! which dotenv and compose take) has lines with no `=`, and `cut -d=
//! -f1`, `sed 's/=.*//'` and `awk -F= '{print $1}'` print those whole; the
//! precise forms are `cut -s -d= -f1` and `sed -n 's/=.*//p'`.

use crate::shell_words::{read_line, Command, Line, Mark, Word};
use std::collections::HashSet;

/// How many levels of lines handed to a shell, a function, `xargs`, a
/// substitution or another `ssh` are followed, here and on the other host.
const MAX_DEPTH: u8 = 4;

/// Whether `line` reads a secrets file on another host and the value comes
/// back or goes on: in the line `ssh` runs there (behind any wrapper, shell
/// or function of this line, or as the script a here-document hands a
/// remote shell), a command prints the file whole or reshaped (`cat`,
/// `head`, `base64`, `xxd`, `tee < .env`), searches it and prints the lines
/// found (`grep API_KEY .env`, `grep -r --include=.env KEY /srv`), cuts the
/// values out of it (`cut -d= -f2`, `awk -F= '{print $2}'`), sends it
/// (`curl -d @.env`, `scp .env other:`), runs a program on it (`find -name
/// .env -exec cat {} +`, `perl -pe1 .env`), or loads or reads it and then
/// shows or sends a value (`. .env; echo "$TOKEN"`, `while read -r l; do
/// echo "$l"; done < .env`); or `scp`, `rsync` or `sftp` copy one from there
/// to here.
///
/// Not a read of a value: `.env` as a pattern (`grep -v .env`), key names
/// only (`cut -d= -f1`, `sed 's/=.*//'`, `awk -F= '{print $1}'`) and values
/// masked (`sed 's/=.*/=***/'`) of a file of `KEY=VALUE` lines, an edit in
/// place (`sed -i`, `perl -pi -e`), a count, a digest or a list of the files
/// that match (`wc`, `sha256sum`, `grep -c`, `grep -l`, `grep -q`), a file of
/// `KEY=VALUE` lines loaded or read only for the commands after it to use
/// (`. .env`, `export $(grep -v '^#' .env | xargs)`, `env $(cat .env |
/// xargs) ./deploy.sh`; any secrets file read whole into a variable,
/// `X=$(cat .env)`), and a line run on this host. A key's name and a mask hide the value only
/// in lines of that shape, as they come out of the file: in a private key,
/// a `.pgpass` or a `config.json` a line has no `=` before its secret, or
/// none at all, and is printed whole, and so is a line `base64` or `fold`
/// made of a `.env`.
pub fn remote_secret_value_read(line: &str) -> bool {
    // Asked of the program names as the shell reads them: `s''sh` runs ssh.
    let unquoted: String = line
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    if !["ssh", "scp", "sftp", "rsync"]
        .iter()
        .any(|name| unquoted.contains(name))
    {
        return false;
    }
    let mut here = vec![line.to_string()];
    let mut remote = Vec::new();
    let mut seen = HashSet::new();
    for depth in 0..=MAX_DEPTH {
        let mut next = Vec::new();
        for text in here.drain(..) {
            if !seen.insert(text.clone()) {
                continue;
            }
            if copies_a_secret_here(&text) {
                return true;
            }
            remote.extend(lines_run_on_another_host(&text));
            if depth < MAX_DEPTH {
                next.extend(lines_handed_on(&text));
            }
        }
        here = next;
    }
    let mut judged = HashSet::new();
    remote
        .iter()
        .any(|text| judged.insert(text.clone()) && value_comes_back(text, 0, &mut HashSet::new()))
}

/// The lines `line` runs on the same host: handed to a shell (`bash -c`,
/// `eval`, `sudo sh -c`), run by a function of the line, built by `xargs`,
/// or run by a substitution.
fn lines_handed_on(line: &str) -> Vec<String> {
    let mut lines = crate::shell::handed_shell_lines(line).lines;
    lines.extend(crate::shell::flow::resolve(line).lines_run(false));
    lines.extend(crate::shell::lines_xargs_builds(line));
    lines.extend(crate::shell::lines_substitutions_run(line));
    lines.retain(|handed| handed != line);
    lines
}

/// The lines `line` runs on another host through `ssh`: as the grammar
/// reads them, as a function of the line runs them there, and as the words
/// of each `ssh` command hand them over ([`ssh_lines_as_written`]).
fn lines_run_on_another_host(line: &str) -> Vec<String> {
    let mut lines = crate::shell::ssh_remote_lines(line);
    lines.extend(crate::shell::flow::resolve(line).lines_run(true));
    lines.extend(ssh_lines_as_written(line));
    lines
}

/// Whether `line`, run on the other host, hands back or sends on what a
/// secrets file there holds: a command of it does, or a line it hands on
/// there does (a shell, a substitution), or a line it runs on a further
/// host through `ssh`.
fn value_comes_back(line: &str, depth: u8, seen: &mut HashSet<String>) -> bool {
    judged(line, depth, seen, false)
}

/// [`value_comes_back`]; `captured`: what `line` prints is captured by the
/// substitution it stands in, and kept in the shell (`X=$(cat .env)`), so
/// only what leaves by another way counts: sent, copied to a file, printed
/// in errors, or shown by a command of its own.
fn judged(line: &str, depth: u8, seen: &mut HashSet<String>, captured: bool) -> bool {
    let key = if captured {
        format!("captured\u{0}{line}")
    } else {
        line.to_string()
    };
    if !seen.insert(key) {
        return false;
    }
    // What goes to another output than the one captured (`>&2`, `tee
    // /dev/stderr`) is judged as printed.
    let captured =
        captured && !line.contains(">&") && !line.split_whitespace().any(is_output_device);
    let read = read_line(line);
    if (0..read.commands.len()).any(|at| command_hands_back(&read, at, captured)) {
        return true;
    }
    if depth >= MAX_DEPTH {
        return false;
    }
    // A substitution whose output the line keeps in the shell: what it
    // reads comes back only where it leaves the capture, or where a
    // command shows what the line kept.
    let kept = kept_substitutions(&read);
    for (text, uses) in &kept {
        if !judged(text, depth + 1, &mut seen.clone(), false) {
            continue;
        }
        if judged(text, depth + 1, seen, true)
            || uses.iter().any(|kept| kept_value_shown(&read, text, kept))
        {
            return true;
        }
    }
    let mut further = lines_handed_on(line);
    further.extend(read.nested.iter().cloned());
    further.extend(lines_run_on_another_host(line));
    further
        .iter()
        .filter(|text| !kept.iter().any(|(kept, _)| kept == *text))
        .any(|text| judged(text, depth + 1, seen, false))
}

/// How a command of a line keeps in the shell what a substitution of it
/// prints.
struct Kept {
    /// The command of the line that keeps it.
    at: usize,
    /// The variable that holds it whole: `X=$(cat .env)`, `export
    /// X="$(...)"`, `env X="$(...)" prog`. `None` where its words are set
    /// as variables, each a `KEY=VALUE` (`export $(grep -v '^#' .env |
    /// xargs)`, `env $(...) prog`).
    captured: Option<String>,
    /// For `env`, where the program it runs with them starts among the
    /// command's words; `None` for a variable of the shell.
    program: Option<usize>,
}

/// The substitutions of `read` whose output a command keeps in the shell or
/// hands to a program's environment, and how each is kept: assigned to a
/// variable, before a program or alone (`X=$(cat .env)`); handed to
/// `export`, `declare`, `typeset`, `readonly` or `local`, assigned to a name
/// (`export X=$(...)`) or as a word of its own (`export $(...)`); or handed
/// to `env` before the program it runs (`env $(...) ./deploy.sh`, not after
/// `-S`, which runs a line of its own). Only one every occurrence of which
/// in the line is kept: one that also stands where it is printed is judged
/// there.
fn kept_substitutions(read: &Line) -> Vec<(String, Vec<Kept>)> {
    let mut kept: Vec<(String, Vec<Kept>)> = Vec::new();
    let mut keep = |line: &String, how: Kept| match kept.iter_mut().find(|(text, _)| text == line) {
        Some((_, uses)) => uses.push(how),
        None => kept.push((line.clone(), vec![how])),
    };
    for (at, command) in read.commands.iter().enumerate() {
        let words = &command.words;
        let mut index = 0;
        while let Some(name) = words
            .get(index)
            .and_then(|word| assignment_name(&word.text))
        {
            for line in &words[index].substitutions {
                keep(
                    line,
                    Kept {
                        at,
                        captured: Some(name.to_string()),
                        program: None,
                    },
                );
            }
            index += 1;
        }
        let Some(program) = words.get(index) else {
            continue;
        };
        match super::token_basename(&program.text) {
            "export" | "declare" | "typeset" | "readonly" | "local" => {
                for word in &words[index + 1..] {
                    let captured = assignment_name(&word.text).map(str::to_string);
                    if captured.is_none() && !whole_substitution(word) {
                        continue;
                    }
                    for line in &word.substitutions {
                        keep(
                            line,
                            Kept {
                                at,
                                captured: captured.clone(),
                                program: None,
                            },
                        );
                    }
                }
            }
            "env" => {
                let mut handed = Vec::new();
                let mut place = index + 1;
                let mut runs_a_line = false;
                while let Some(word) = words.get(place) {
                    let text = word.text.as_str();
                    if text == "--split-string"
                        || text.starts_with("--split-string=")
                        || short_flags(text).is_some_and(|flags| flags.contains('S'))
                    {
                        runs_a_line = true;
                        break;
                    }
                    if matches!(text, "-u" | "-C" | "--unset" | "--chdir") {
                        place += 2;
                        continue;
                    }
                    if text.starts_with('-') && text.len() > 1 {
                        place += 1;
                        continue;
                    }
                    let captured = assignment_name(text).map(str::to_string);
                    if captured.is_none() && !whole_substitution(word) {
                        break;
                    }
                    handed.extend(
                        word.substitutions
                            .iter()
                            .map(|line| (line.clone(), captured.clone())),
                    );
                    place += 1;
                }
                if runs_a_line {
                    continue;
                }
                for (line, captured) in handed {
                    keep(
                        &line,
                        Kept {
                            at,
                            captured,
                            program: Some(place),
                        },
                    );
                }
            }
            _ => {}
        }
    }
    kept.retain(|(text, uses)| {
        read.nested.iter().filter(|nested| *nested == text).count() == uses.len()
    });
    kept
}

/// The name a word assigns (`X=...`, `X+=...`), when it is an assignment.
fn assignment_name(text: &str) -> Option<&str> {
    let (name, _) = text.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    (!name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(name)
}

/// Whether a word is one substitution and nothing else (`$(...)`,
/// `"$(...)"`, a backquoted line).
fn whole_substitution(word: &Word) -> bool {
    word.substitutions.len() == 1
        && ((word.text.starts_with("$(") && word.text.ends_with(')'))
            || (word.text.len() > 1 && word.text.starts_with('`') && word.text.ends_with('`')))
}

/// Whether what the substitution `text` printed, kept as `kept` says by a
/// command of `read`, is shown or sent: a command shows the variable that
/// holds it or every variable; or its words were set as variables (`export
/// $(...)`) and are not the `KEY=VALUE` lines of a file of them, each whole
/// ([`prints_env_lines`]), so that one that is no assignment is printed in
/// an error; or `env` runs no program (it prints the environment) or one
/// that shows them.
fn kept_value_shown(read: &Line, text: &str, kept: &Kept) -> bool {
    if kept.captured.is_none() && !prints_env_lines(text) {
        return true;
    }
    let captured: Vec<&str> = kept.captured.as_deref().into_iter().collect();
    let command = &read.commands[kept.at];
    match kept.program {
        Some(program) => {
            if program >= command.words.len() {
                return true;
            }
            let mut runs = command.clone();
            runs.words = command.words[program..].to_vec();
            super::secret_globs::command_shows_values(read, &runs, &captured)
        }
        None => {
            let start = command
                .words
                .iter()
                .position(|word| assignment_name(&word.text).is_none())
                .unwrap_or(command.words.len());
            let mut runs = command.clone();
            runs.words = command.words[start..].to_vec();
            (!runs.words.is_empty()
                && super::secret_globs::command_shows_values(read, &runs, &captured))
                || super::secret_globs::values_kept_shown_after(read, kept.at, &captured, text)
        }
    }
}

/// Whether `line` prints the `KEY=VALUE` lines of files of them, each whole
/// or as words joined (`grep -v '^#' .env | xargs`, `cat .env`, `xargs <
/// .env`): one pipeline, each command of which takes no secrets file but
/// such a file and keeps the lines whole ([`keeps_lines_whole`]), or is
/// `xargs` running no program (which prints the words it reads).
fn prints_env_lines(line: &str) -> bool {
    let read = read_line(line);
    if read.commands.is_empty() || !read.nested.is_empty() {
        return false;
    }
    let last = read.commands.len() - 1;
    read.commands.iter().enumerate().all(|(at, command)| {
        if at < last && !command.piped {
            return false;
        }
        let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
        let Some(start) = super::effective_command_index(&texts) else {
            return false;
        };
        let program = super::token_basename(&texts[start]).to_ascii_lowercase();
        let words = &command.words[start + 1..];
        let names = taken_names(&read, at, &program, words);
        let env_only = names.iter().all(|name| secret_shape(name) != Some(false));
        env_only
            && (keeps_lines_whole(&program, words)
                || (program == "xargs" && XargsWords::read(words).runs.is_empty()))
    })
}

/// The lines the `ssh` commands of `line` hand another host, read from the
/// words as this host's shell hands them over, where the grammar gives
/// none: a program name split by quotes (`s''sh`) is `ssh`, and an
/// expansion in double quotes stays as written (`ssh h "cat .env; echo
/// $USER"` runs `cat .env` there whatever `$USER` holds). A command set
/// with `-o RemoteCommand=` is one, and so is the script a remote shell
/// reads on its input when `ssh` is handed no command, or a shell with no
/// `-c`: a here-document, a here-string, or what `echo` or `printf` pipe
/// into it.
fn ssh_lines_as_written(line: &str) -> Vec<String> {
    let read = read_line(line);
    let mut lines = Vec::new();
    for (at, command) in read.commands.iter().enumerate() {
        let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
        let Some(start) = program_index(&texts) else {
            continue;
        };
        if !super::token_basename(&texts[start]).eq_ignore_ascii_case("ssh") {
            continue;
        }
        let Some(remote) = ssh_remote(&command.words[start + 1..]) else {
            continue;
        };
        let reads_a_script = match remote.command {
            Some(words) => {
                let there = words
                    .iter()
                    .map(|word| word.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                let script = shell_reads_its_input(&there);
                lines.push(there);
                script
            }
            None => remote.set_command.is_empty(),
        };
        lines.extend(remote.set_command);
        if reads_a_script {
            lines.extend(command.inputs.iter().cloned());
            if let Some(before) = at.checked_sub(1).map(|before| &read.commands[before]) {
                if before.piped {
                    lines.extend(printed_words(before));
                }
            }
        }
    }
    lines
}

/// Where the program a command runs starts among its words `texts`: past
/// the wrappers the guard knows (`sudo`, `env`, `timeout`) and `sshpass`
/// with its options (`sshpass -p PASS ssh h ...`, `sshpass -f FILE scp
/// ...`), which runs the program after them.
fn program_index(texts: &[String]) -> Option<usize> {
    let start = super::effective_command_index(texts)?;
    if super::token_basename(&texts[start]) != "sshpass" {
        return Some(start);
    }
    let mut at = start + 1;
    while let Some(text) = texts.get(at) {
        if text == "--" {
            at += 1;
            break;
        }
        let Some(flags) = short_flags(text) else {
            break;
        };
        at += 1;
        // `-f FILE`, `-d FD`, `-p PASSWORD`, `-P PROMPT`: the value glued
        // or the next word.
        if let Some(index) = flags.find(['f', 'd', 'p', 'P']) {
            if index + 1 == flags.len() {
                at += 1;
            }
        }
    }
    let rest = texts.get(at..)?;
    program_index(rest).map(|index| at + index)
}

/// Where the command an `ssh` command runs on another host stands among the
/// words after `ssh`, and the commands its `-o RemoteCommand=` sets.
struct SshRemote<'a> {
    /// The words of its command; `None` when it names none.
    command: Option<&'a [Word]>,
    set_command: Vec<String>,
}

/// [`SshRemote`] for the words after `ssh`: past its options (an option's
/// value too, read again after the host, as `ssh` does) and the host.
/// `None` where an option is not one `ssh` takes (it then runs nothing) or
/// no host is named.
fn ssh_remote(words: &[Word]) -> Option<SshRemote<'_>> {
    let options = super::ssh_options("ssh")?;
    let mut set_command = Vec::new();
    let mut host = false;
    let mut options_end = false;
    let mut at = 0;
    while let Some(word) = words.get(at) {
        at += 1;
        let text = word.text.as_str();
        if !options_end && text == "--" {
            options_end = true;
            continue;
        }
        if !options_end && text.len() > 1 && text.starts_with('-') {
            for (index, letter) in text[1..].char_indices() {
                if options.valued.contains(letter) {
                    let glued = &text[1 + index + letter.len_utf8()..];
                    let value = if glued.is_empty() {
                        at += 1;
                        words.get(at - 1).map(|word| word.text.as_str())
                    } else {
                        Some(glued)
                    };
                    if letter == 'o' {
                        set_command.extend(value.and_then(remote_command_setting));
                    }
                    break;
                }
                if !options.plain.contains(letter) {
                    return None;
                }
            }
            continue;
        }
        if host {
            return Some(SshRemote {
                command: Some(&words[at - 1..]),
                set_command,
            });
        }
        host = true;
    }
    host.then_some(SshRemote {
        command: None,
        set_command,
    })
}

/// The command an `ssh -o` setting has the other host run
/// (`RemoteCommand=cat .env`, `RemoteCommand cat .env`).
fn remote_command_setting(setting: &str) -> Option<String> {
    let (name, value) = setting.trim_start().split_once(['=', ' ', '\t'])?;
    name.eq_ignore_ascii_case("remotecommand")
        .then(|| value.trim_start_matches(['=', ' ', '\t']).to_string())
}

/// Shells that run the script they read on their input when handed no
/// command (`ssh h bash <<EOF`, `ssh h sudo -i <<EOF`).
const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "su",
];

/// Whether `line`, run by `ssh` on the other host, is a shell that reads its
/// script on its input: a shell with no `-c`, or `sudo` with no program.
fn shell_reads_its_input(line: &str) -> bool {
    let read = read_line(line);
    let [command] = read.commands.as_slice() else {
        return false;
    };
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    match super::effective_command_index(&texts) {
        Some(start) => {
            SHELLS.contains(
                &super::token_basename(&texts[start])
                    .to_ascii_lowercase()
                    .as_str(),
            ) && !texts[start + 1..]
                .iter()
                .any(|word| short_flags(word).is_some_and(|flags| flags.contains('c')))
        }
        None => texts
            .first()
            .is_some_and(|word| matches!(super::token_basename(word), "sudo" | "doas" | "run0")),
    }
}

/// The words `echo` or `printf` print, each taken as a line a shell reading
/// them on its input may run.
fn printed_words(command: &Command) -> Vec<String> {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return Vec::new();
    };
    let program = super::token_basename(&texts[start]);
    if !matches!(program, "echo" | "printf") {
        return Vec::new();
    }
    // printf reads its format's escapes: `printf 'cat .env\n'` prints a
    // line, not a name that ends in `\n`.
    texts[start + 1..]
        .iter()
        .map(|text| {
            if program == "printf" {
                text.replace("\\n", "\n").replace("\\t", "\t")
            } else {
                text.clone()
            }
        })
        .collect()
}

/// How a command takes a secrets file.
enum Takes {
    /// Not at all, or without anything it holds coming out.
    Nothing,
    /// Loaded into the shell (`. FILE`): its values come out only through a
    /// later command that shows or sends them.
    Loaded,
    /// Read into variables (`read X < FILE`, a loop whose commands only keep
    /// its lines): its values come out only through a later command that
    /// shows or sends them.
    ReadIn,
    /// What it holds comes out on the command's output.
    Value,
    /// What it holds is sent to another host, whatever the command prints.
    Sent,
    /// What it holds is printed in the errors of the shell that runs it as
    /// commands (`. ~/.ssh/id_rsa` prints each line that is no command, an
    /// `export "$line"` each one that is no assignment): they come back on
    /// the other output, whatever this one goes through.
    Errors,
}

/// The secrets files on a command's input (`< FILE`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    /// None.
    NoSecret,
    /// Only files of `KEY=VALUE` lines ([`secret_shape`]).
    EnvFile,
    /// Another secrets file, or a pattern that could match one.
    OtherSecret,
}

impl Input {
    fn of(command: &Command) -> Self {
        let mut input = Input::NoSecret;
        for word in command
            .reads
            .iter()
            .filter(|word| word_names_a_secret(word))
        {
            if secret_shape(&word.text) != Some(true) {
                return Input::OtherSecret;
            }
            input = Input::EnvFile;
        }
        input
    }

    fn secret(self) -> bool {
        self != Input::NoSecret
    }
}

/// Whether command `at` of `read` hands back or sends on what a secrets
/// file holds; `captured`: what the line prints is captured by the
/// substitution it stands in ([`judged`]).
fn command_hands_back(read: &Line, at: usize, captured: bool) -> bool {
    let command = &read.commands[at];
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let input = Input::of(command);
    let on_input = input.secret();
    let start = program_index(&texts);
    // `env -S 'cat .env'` runs the words its string splits into, in the
    // same place of the line (the guard's reading finds no program there).
    let env = texts[..start.map_or(texts.len(), |start| start + 1)]
        .iter()
        .position(|text| super::token_basename(text) == "env");
    if let Some(split) = env.and_then(|env| super::env_split_command(&texts[env..])) {
        let mut runs = read.clone();
        runs.commands[at].words = split
            .into_iter()
            .map(|text| Word {
                text,
                ..Word::default()
            })
            .collect();
        return command_hands_back(&runs, at, captured);
    }
    let Some(mut start) = start else {
        // No program: `$(< .env)` stands for what the file holds, and a
        // group with a secrets file on its input (`{ ...; } < .env`) reads
        // it in commands this one does not show.
        return on_input && output_comes_back(read, at, false, captured);
    };
    // `builtin source F` and `command . F` load the file as well.
    while matches!(texts[start].as_str(), "builtin" | "command") && start + 1 < texts.len() {
        start += 1;
    }
    let words = &command.words[start + 1..];
    // A program the text does not show (`"$PAGER" .env`, `$(which cat)
    // .env`): what it does with the file is not known.
    if command.words[start].has(Mark::Expansion) || texts[start].contains(['$', '`']) {
        return (on_input || words.iter().any(word_names_a_secret))
            && output_comes_back(read, at, false, captured);
    }
    let program = super::token_basename(&texts[start]).to_ascii_lowercase();
    let taken = match program.as_str() {
        "done" => loop_takes(read, at, input),
        "xargs" => xargs_takes(read, at, words),
        _ => takes(&program, words, input, &command.inputs),
    };
    match taken {
        Takes::Nothing => false,
        // Traced (`set -x`), a load prints each assignment it runs.
        Takes::Loaded => {
            traced_before(read, at) || super::secret_globs::load_shows_values(read, at)
        }
        Takes::ReadIn => {
            super::secret_globs::values_shown_after(read, at)
                || (input != Input::EnvFile && declares_a_value_after(read, at))
                || (traced_before(read, at) && uses_a_variable(read, at))
        }
        Takes::Value => {
            let whole_env_lines = keeps_lines_whole(&program, words)
                && only_env_files(&taken_names(read, at, &program, words));
            output_comes_back(read, at, whole_env_lines, captured)
        }
        Takes::Sent | Takes::Errors => true,
    }
}

/// Whether a command of `read` other than command `at` names a variable or
/// runs a substitution: traced, the shell prints it with the value.
fn uses_a_variable(read: &Line, at: usize) -> bool {
    read.commands.iter().enumerate().any(|(index, command)| {
        index != at
            && command
                .words
                .iter()
                .any(|word| word.text.contains(['$', '`']) || !word.substitutions.is_empty())
    })
}

/// Whether a command of `read` after command `at` hands a variable to
/// `export`, `declare`, `typeset`, `readonly` or `local` (`export "$X"`):
/// a line that is no assignment is printed in its error, whole.
fn declares_a_value_after(read: &Line, at: usize) -> bool {
    read.commands[at + 1..].iter().any(declares_a_value)
}

/// Whether `command` is `export`, `declare`, `typeset`, `readonly` or
/// `local` handed a word that holds a variable or a substitution.
fn declares_a_value(command: &Command) -> bool {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return false;
    };
    matches!(
        super::token_basename(&texts[start]),
        "export" | "declare" | "typeset" | "readonly" | "local"
    ) && command.words[start + 1..]
        .iter()
        .any(|word| word.text.contains(['$', '`']) || !word.substitutions.is_empty())
}

/// The names of the secrets files command `at` of `read`, run as `program`
/// with `words`, takes: the files it reads (for a search, those it searches,
/// opens patterns from or looks for in the folders it walks; for any other
/// program every word after it), those on its input, and the one `find`
/// finds or a command piped into `xargs` prints.
fn taken_names(read: &Line, at: usize, program: &str, words: &[Word]) -> Vec<String> {
    let command = &read.commands[at];
    let mut names: Vec<String> = match program {
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" | "ag" | "ack" => {
            let search = Search::read(program, words);
            search
                .files
                .iter()
                .chain(&search.pattern_files)
                .map(|word| word.text.clone())
                .chain(
                    search
                        .included
                        .iter()
                        .filter(|glob| !glob.starts_with('!'))
                        .cloned(),
                )
                .collect()
        }
        _ => words.iter().map(|word| word.text.clone()).collect(),
    };
    names.extend(command.reads.iter().map(|word| word.text.clone()));
    match program {
        "find" => names.extend(find_secret(words)),
        "xargs" => names.extend(feeder(read, at).and_then(names_printed)),
        _ => {}
    }
    names
}

/// Whether each secrets file `names` name is a file of `KEY=VALUE` lines
/// ([`secret_shape`]), and one is.
fn only_env_files(names: &[String]) -> bool {
    let mut env = false;
    for name in names {
        match secret_shape(name) {
            Some(false) => return false,
            Some(true) => env = true,
            None => {}
        }
    }
    env
}

/// Whether the files a command reads, `files` (its input when it names none
/// or `-`), are files of `KEY=VALUE` lines wherever they are secrets files.
fn reads_only_env_files(files: &[&Word], input: Input) -> bool {
    let reads_input = files.is_empty() || files.iter().any(|word| word.text == "-");
    !(reads_input && input == Input::OtherSecret)
        && files
            .iter()
            .filter(|word| word_names_a_secret(word))
            .all(|word| secret_shape(&word.text) == Some(true))
}

/// What a word names among the secrets files the guard knows: `None` when
/// no piece of it names one and no pattern in it could match one; `Some
/// (true)` when each one it names, or could match, is a file of `KEY=VALUE`
/// lines (`.env`, `.env.local`, `prod.env`) and no other secrets file;
/// `Some(false)` otherwise. A brace group is read as the words it makes,
/// and a pattern as the secrets files it could match ([`glob_secret`]).
fn secret_shape(text: &str) -> Option<bool> {
    let mut shape = None;
    for piece in text.split(['=', '@', '(', ')', ',', '\'', '"', '<', '>', ' ']) {
        if piece.is_empty() {
            continue;
        }
        let spelled = if piece.contains('{') {
            match super::names_spelled_out(piece) {
                Some(spelled) => spelled,
                None => return Some(false),
            }
        } else {
            piece.to_string()
        };
        for piece in spelled.split_whitespace() {
            match piece_shape(piece) {
                Some(false) => return Some(false),
                Some(true) => shape = Some(true),
                None => {}
            }
        }
    }
    shape
}

/// [`secret_shape`] for a piece of a word with no brace group in it.
fn piece_shape(piece: &str) -> Option<bool> {
    let name = piece.rsplit('/').next().unwrap_or(piece);
    let pattern = name.contains(['*', '?', '[']);
    if pattern {
        if let Some(found) = glob_secret(piece) {
            return Some(is_env_file(&found));
        }
    }
    super::check_sensitive_path(piece).map(|_| !pattern && is_env_file(piece))
}

/// Whether `path` names a file of `KEY=VALUE` lines (`.env`, `.env.local`,
/// `prod.env`) and no other secrets file the guard knows (not
/// `.ssh/.env`, not `.env.key`), as written or in its normal form.
fn is_env_file(path: &str) -> bool {
    let normal = super::normalize_command(path);
    let forms = [path, normal.as_str()];
    let names = |secret: &str| {
        forms
            .iter()
            .any(|form| super::sensitive_pattern_in(form, secret, false))
    };
    names(".env")
        && super::SENSITIVE_PATHS
            .iter()
            .filter(|secret| **secret != ".env")
            .all(|secret| !names(secret))
}

/// Programs that print what the files named on their line hold, whole or
/// reshaped (encoded, as hex or octal, sorted, numbered, compared, joined,
/// converted).
const PRINTERS: &[&str] = &[
    "cat",
    "tac",
    "head",
    "tail",
    "less",
    "more",
    "most",
    "nl",
    "strings",
    "base64",
    "base32",
    "basenc",
    "od",
    "xxd",
    "hexdump",
    "hd",
    "rev",
    "fold",
    "paste",
    "look",
    "sort",
    "uniq",
    "column",
    "pr",
    "fmt",
    "expand",
    "unexpand",
    "diff",
    "sdiff",
    "comm",
    "join",
    "jq",
    "yq",
    "bat",
    "batcat",
    "dd",
    "iconv",
    "zcat",
    "zless",
    "zmore",
    "bzcat",
    "xzcat",
    "zstdcat",
    "uuencode",
    "shuf",
    "pv",
    "ptx",
    "tsort",
    "hexyl",
    "pygmentize",
    "highlight",
    "vis",
];

/// Programs that send what they are handed on input, or a file named after
/// an `@` or as the file to upload.
const SENDERS: &[&str] = &[
    "curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat", "telnet", "mail",
    "mailx", "sendmail", "mutt",
];

/// Programs that copy files between hosts: one named for another host
/// (`host:path`) is where a file goes, or where it comes from.
const COPIERS: &[&str] = &["scp", "rsync", "sftp"];

/// Programs that copy files to cloud storage (`aws s3 cp`, `gsutil cp`,
/// `rclone copy`, `az storage blob upload`).
const CLOUD_COPIERS: &[&str] = &[
    "aws", "gsutil", "gcloud", "az", "rclone", "azcopy", "s3cmd", "mc",
];

/// The words that make a cloud program copy or upload files.
const CLOUD_COPY_VERBS: &[&str] = &[
    "cp",
    "mv",
    "sync",
    "rsync",
    "mirror",
    "copy",
    "copyto",
    "move",
    "moveto",
    "rcat",
    "put",
    "put-object",
    "upload",
    "upload-batch",
];

/// Whether a cloud program run with `words` copies a secrets file up: it
/// copies or uploads (`cp`, `sync`, `put-object`, `upload`) and a word names
/// a secrets file, other than the last operand, where a copy writes (`aws
/// s3 cp s3://b/x .env` fetches one).
fn cloud_copy_sends(words: &[Word]) -> bool {
    if !words
        .iter()
        .any(|word| CLOUD_COPY_VERBS.contains(&word.text.as_str()))
    {
        return false;
    }
    let last = words.len().saturating_sub(1);
    words.iter().enumerate().any(|(at, word)| {
        let written_to = at == last && at > 0 && !words[at - 1].text.starts_with('-');
        word_names_a_secret(word) && !written_to
    })
}

/// Interpreters handed code on the line, or a script and its arguments:
/// code that opens a secrets file (`open('.env')`) may print any of it, and
/// so may code handed one to read (`perl -pe1 .env`, `python3 x.py .env`).
const INTERPRETERS: &[&str] = &[
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "bun", "deno",
];

/// Compressors: what they make of a file comes out with `-c`.
const COMPRESSORS: &[&str] = &["gzip", "bzip2", "xz", "zstd", "lz4", "brotli", "pigz"];

/// Programs that stop a value they are handed on input: they print a
/// count or a digest of it, or nothing.
const STOPS: &[&str] = &[
    "wc",
    "md5sum",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "b2sum",
    "cksum",
    "sum",
    "true",
    ":",
    "false",
];

/// How a command run as `program` with `words` after it takes a secrets
/// file; `input`: the secrets files on its input (`< .env`); `inputs`: the
/// text a here-document or a here-string hands it.
fn takes(program: &str, words: &[Word], input: Input, inputs: &[String]) -> Takes {
    let on_input = input.secret();
    let named = || words.iter().any(word_names_a_secret);
    let value = |yes: bool| if yes { Takes::Value } else { Takes::Nothing };
    let sent = |yes: bool| if yes { Takes::Sent } else { Takes::Nothing };
    match program {
        // A file of `KEY=VALUE` lines loads with nothing printed; any other
        // secrets file is run as commands, and each line that is none is
        // printed whole in an error (`. ~/.ssh/id_rsa`, `. ~/.pgpass`).
        "." | "source" => match words.first().filter(|word| word_names_a_secret(word)) {
            Some(file) if secret_shape(&file.text) == Some(true) => Takes::Loaded,
            Some(_) => Takes::Errors,
            None => Takes::Nothing,
        },
        "read" | "mapfile" | "readarray" => {
            if on_input {
                Takes::ReadIn
            } else {
                Takes::Nothing
            }
        }
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" | "ag" | "ack" => {
            let search = Search::read(program, words);
            value(!search.quiet && search.reads_a_secret(on_input))
        }
        "cut" => {
            let cut = Cut::read(words);
            let names_only = cut.names_only() && reads_only_env_files(&cut.files, input);
            value(!names_only && reads_a_secret(&cut.files, on_input))
        }
        "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk" => {
            let awk = Awk::read(words);
            let names_only = awk.names_only() && reads_only_env_files(&awk.files, input);
            value(!names_only && reads_a_secret(&awk.files, on_input))
        }
        "sed" | "gsed" => {
            let sed = Sed::read(words);
            let hides = sed.hides_values(reads_only_env_files(&sed.files, input));
            value(!hides && reads_a_secret(&sed.files, on_input))
        }
        "find" => find_takes(words),
        "openssl" => openssl_takes(words, on_input),
        // `cmp -l` and `cmp -b` print the bytes that differ.
        "cmp" => value(
            (on_input || named())
                && words.iter().any(|word| {
                    matches!(word.text.as_str(), "--verbose" | "--print-bytes")
                        || short_flags(&word.text).is_some_and(|flags| flags.contains(['l', 'b']))
                }),
        ),
        // GNU parallel runs a command on each argument after `:::` or on
        // each line of a file after `::::`, or runs the arguments
        // themselves: what it does with a secrets file it is handed is not
        // read here.
        "parallel" => value(on_input || named()),
        _ if CLOUD_COPIERS.contains(&program) => sent(cloud_copy_sends(words)),
        _ if PRINTERS.contains(&program) => value(on_input || named()),
        _ if SENDERS.contains(&program) => sent(on_input || sends_a_secret(words)),
        _ if COPIERS.contains(&program) => {
            let (sources, destination) = copy_operands(program, words);
            let remote = destination.is_some_and(names_another_host);
            sent(
                sources.iter().any(|source| {
                    secret_on_another_host(source) || (remote && names_a_secret(source))
                }),
            )
        }
        _ if INTERPRETERS.contains(&program)
            || INTERPRETERS
                .contains(&program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')) =>
        {
            interpreter_takes(program, words, on_input, inputs)
        }
        _ if SCRIPT_SHELLS.contains(&program) => shell_takes(words, input),
        "tar" | "zip" => value(named() && words.iter().any(|word| word.text == "-")),
        // A compressor writes to its output when told to (`-c`), and when it
        // reads its input with no file named (`gzip < .env`, `xz < .env |
        // base64`); `gzip .env` writes `.env.gz` instead.
        _ if COMPRESSORS.contains(&program) => value(
            (on_input
                && words
                    .iter()
                    .all(|word| word.text.starts_with('-') && word.text != "-"))
                || ((on_input || named())
                    && words.iter().any(|word| {
                        word.text == "-"
                            || matches!(word.text.as_str(), "--stdout" | "--to-stdout")
                            || short_flags(&word.text).is_some_and(|flags| flags.contains('c'))
                    })),
        ),
        // A program not read here, handed a secrets file on its input (`tee
        // < .env`, `tr a a < .env`), unless it only counts or digests it; or
        // handed one and a device that is the output (`cp .env /dev/stdout`).
        _ => value(
            (on_input && !STOPS.contains(&program))
                || (named() && words.iter().any(|word| is_output_device(&word.text))),
        ),
    }
}

/// Shells that run a script file named as their first operand, or read on
/// their input.
const SCRIPT_SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash"];

/// How a shell run with `words` takes a secrets file: run as its script
/// (`bash ~/.pgpass`), or on its input, any but a file of `KEY=VALUE` lines
/// prints each line that is no command in an error; handed to a script as
/// an argument (`bash x.sh .env`), what the script does with it is not
/// known. Code handed with `-c` is a line of its own, read where it is
/// handed on.
fn shell_takes(words: &[Word], input: Input) -> Takes {
    let mut operands = Vec::new();
    let mut options = true;
    for word in words {
        let text = word.text.as_str();
        if options && text == "--" {
            options = false;
            continue;
        }
        if options && (text.starts_with('-') || text.starts_with('+')) && text.len() > 1 {
            if short_flags(text).is_some_and(|flags| flags.contains('c')) {
                return Takes::Nothing;
            }
            continue;
        }
        options = false;
        operands.push(word);
    }
    let script = operands.first().copied();
    let script_shape = script
        .filter(|word| word_names_a_secret(word))
        .map(|word| secret_shape(&word.text) == Some(true));
    let reads_input = script.is_none_or(|word| word.text == "-");
    let input_shape = (reads_input && input.secret()).then_some(input == Input::EnvFile);
    // Traced (`-x`) or echoed (`-v`), every line it runs is printed.
    if script_shape.or(input_shape).is_some() && traces(words) {
        return Takes::Errors;
    }
    if script_shape == Some(false) || input_shape == Some(false) {
        return Takes::Errors;
    }
    // A file of `KEY=VALUE` lines on its input: read as before, as handed
    // back.
    if input_shape == Some(true)
        || operands
            .iter()
            .skip(1)
            .any(|word| word_names_a_secret(word))
    {
        return Takes::Value;
    }
    Takes::Nothing
}

/// Whether a shell's options, or `set`'s, `words`, turn on tracing or
/// echoing (`-x`, `-v`, `-o xtrace`, `-o verbose`), by which the shell
/// prints each command it runs, a loaded file's assignments with them.
fn traces(words: &[Word]) -> bool {
    words.iter().enumerate().any(|(at, word)| {
        short_flags(&word.text).is_some_and(|flags| flags.contains(['x', 'v']))
            || (word.text == "-o"
                && words
                    .get(at + 1)
                    .is_some_and(|next| matches!(next.text.as_str(), "xtrace" | "verbose")))
    })
}

/// Whether the shell traces or echoes the commands it runs when it reaches
/// command `at` of `read`: the last `set` before it that names tracing or
/// echoing turned it on (`set -x`, `set -ev`, `set -o xtrace`), not off
/// (`set +x`).
fn traced_before(read: &Line, at: usize) -> bool {
    let mut traced = false;
    for command in &read.commands[..at] {
        let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
        let Some(start) = super::effective_command_index(&texts) else {
            continue;
        };
        if texts[start] != "set" {
            continue;
        }
        let words = &command.words[start + 1..];
        if traces(words) {
            traced = true;
        }
        let off = words.iter().enumerate().any(|(index, word)| {
            word.text
                .strip_prefix('+')
                .is_some_and(|flags| !flags.starts_with('+') && flags.contains(['x', 'v']))
                || (word.text == "+o"
                    && words
                        .get(index + 1)
                        .is_some_and(|next| matches!(next.text.as_str(), "xtrace" | "verbose")))
        });
        if off {
            traced = false;
        }
    }
    traced
}

/// How the loop a `done` with a secrets file on its input closes takes it
/// (`while read -r l; do ...; done < .env`): read into variables when every
/// command of the loop only reads a line, keeps it, tests it or moves on;
/// handed back otherwise, for a command of it may print or send a line
/// (`echo "$l"`). Read from any but a file of `KEY=VALUE` lines, a line
/// handed to `export`, `declare` or `local` that is no assignment is
/// printed in its error.
fn loop_takes(read: &Line, at: usize, input: Input) -> Takes {
    if !input.secret() {
        return Takes::Nothing;
    }
    let mut depth = 0usize;
    let mut first = None;
    for index in (0..at).rev() {
        match read.commands[index]
            .words
            .first()
            .map(|word| word.text.as_str())
        {
            Some("done") => depth += 1,
            Some("while" | "until" | "for" | "select") => {
                if depth == 0 {
                    first = Some(index);
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    let Some(first) = first else {
        return Takes::Value;
    };
    let body = &read.commands[first..at];
    if input != Input::EnvFile && body.iter().any(declares_a_value) {
        return Takes::Errors;
    }
    if body.iter().all(keeps_what_it_reads) {
        Takes::ReadIn
    } else {
        Takes::Value
    }
}

/// Whether a command of a loop handed a secrets file prints, sends and
/// writes none of what it reads: it reads a line into a variable, sets,
/// exports or tests one, or moves to the next turn. Not `export` or
/// `declare` alone, which print every variable.
fn keeps_what_it_reads(command: &Command) -> bool {
    if command.writes_file
        || !command.inputs.is_empty()
        || command
            .words
            .iter()
            .any(|word| !word.substitutions.is_empty() || word.text.contains('`'))
    {
        return false;
    }
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return true;
    };
    let program = super::token_basename(&texts[start]);
    let shows_all = texts
        .get(start + 1)
        .is_none_or(|next| next == "-p" || next == "-x");
    match program {
        "export" | "declare" | "typeset" | "readonly" => !shows_all,
        "read" | "local" | "unset" | "shift" | "continue" | "break" | ":" | "true" | "false"
        | "test" | "[" | "[[" | "for" | "select" => true,
        _ => false,
    }
}

/// How `xargs`, run with `words`, takes a secrets file: the command it
/// runs as written (`xargs cat .env`: GNU xargs runs it once even when its
/// input holds no name, and any name it is handed only adds to it); the
/// lines of one it reads its arguments from (`-a .env`) go to that command;
/// and a secrets file a command piped into it prints the name of (`find
/// -name .env | xargs cat`, `grep -l KEY .env | xargs cat`) is handed to it.
fn xargs_takes(read: &Line, at: usize, words: &[Word]) -> Takes {
    let xargs = XargsWords::read(words);
    if xargs.arg_file_secret {
        return Takes::Value;
    }
    match runs_on(xargs.runs, None) {
        Takes::Nothing | Takes::Loaded | Takes::ReadIn => {}
        taken => return taken,
    }
    // Names on its own input, a here-string or a here-document (`xargs cat
    // <<< .env`), are handed on as those a command piped into it prints.
    let on_input: Vec<Word> = read.commands[at]
        .inputs
        .iter()
        .flat_map(|input| input.split_whitespace())
        .map(|piece| Word {
            text: piece.to_string(),
            ..Word::default()
        })
        .collect();
    if let Some(found) = least_kept(on_input.iter().filter_map(word_secret)) {
        return runs_on(xargs.runs, Some(&found));
    }
    match feeder(read, at).and_then(names_printed) {
        Some(found) => runs_on(xargs.runs, Some(&found)),
        None => Takes::Nothing,
    }
}

/// `xargs` as its words read: whether it reads its arguments from a
/// secrets file (`-a .env`), and the words of the command it runs (none:
/// it prints the words it reads, as `echo` does).
struct XargsWords<'a> {
    arg_file_secret: bool,
    runs: &'a [Word],
}

impl<'a> XargsWords<'a> {
    fn read(words: &'a [Word]) -> Self {
        let mut arg_file_secret = false;
        let mut index = 0;
        while let Some(word) = words.get(index) {
            let text = word.text.as_str();
            if text == "--" {
                index += 1;
                break;
            }
            if !text.starts_with('-') || text == "-" {
                break;
            }
            index += 1;
            if let Some(long) = text.strip_prefix("--") {
                let (name, glued) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                let valued = matches!(
                    name,
                    "arg-file" | "delimiter" | "max-args" | "max-procs" | "max-chars"
                );
                let value = match glued {
                    Some(value) => Some(value),
                    None if valued => {
                        index += 1;
                        words.get(index - 1).map(|word| word.text.as_str())
                    }
                    None => None,
                };
                arg_file_secret |= name == "arg-file" && value.is_some_and(names_a_secret);
                continue;
            }
            for (place, letter) in text[1..].char_indices() {
                let rest = &text[1 + place + letter.len_utf8()..];
                if "adEILnPs".contains(letter) {
                    let value = if rest.is_empty() {
                        index += 1;
                        words.get(index - 1).map(|word| word.text.as_str())
                    } else {
                        Some(rest)
                    };
                    arg_file_secret |= letter == 'a' && value.is_some_and(names_a_secret);
                    break;
                }
                if "eil".contains(letter) {
                    break;
                }
            }
        }
        XargsWords {
            arg_file_secret,
            runs: words.get(index..).unwrap_or_default(),
        }
    }
}

/// The command whose output reaches command `at` of `read` as names to
/// hand on (`find -name .env | xargs cat`): the one piped into it, or past
/// commands that only pass some of the names on (`| sort |`, `| head -n 1
/// |`), the one piped into those.
fn feeder(read: &Line, at: usize) -> Option<&Command> {
    let mut at = at.checked_sub(1)?;
    loop {
        let command = &read.commands[at];
        if !command.piped {
            return None;
        }
        if at > 0 && read.commands[at - 1].piped && passes_names_on(command) {
            at -= 1;
            continue;
        }
        return Some(command);
    }
}

/// Whether `command`, handed names on its input, prints only some of them,
/// whole: `sort`, `uniq`, `head`, `tail`, `tac`, `shuf`, `cat` with options
/// only, or a search of its input that prints the lines it finds.
fn passes_names_on(command: &Command) -> bool {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return false;
    };
    let program = super::token_basename(&texts[start]).to_ascii_lowercase();
    let words = &command.words[start + 1..];
    match program.as_str() {
        "sort" | "uniq" | "head" | "tail" | "tac" | "shuf" => true,
        "cat" => words.iter().all(|word| word.text.starts_with('-')),
        "grep" | "egrep" | "fgrep" => {
            let search = Search::read(&program, words);
            !search.quiet && search.files.is_empty()
        }
        _ => false,
    }
}

/// How the command `words` write takes a secrets file: as written when
/// `found` is `None`, or handed `found` in place of `{}`, or after its
/// words (`find -exec cat {} +`, `xargs cat`). `None` of its words: nothing
/// is run.
fn runs_on(words: &[Word], found: Option<&str>) -> Takes {
    let placeholder = words.iter().any(|word| word.text.contains("{}"));
    let handed: Vec<Word> = match found {
        None => words.to_vec(),
        Some(found) => words
            .iter()
            .map(|word| {
                if word.text.contains("{}") {
                    Word {
                        text: word.text.replace("{}", found),
                        ..Word::default()
                    }
                } else {
                    word.clone()
                }
            })
            .chain((!placeholder).then(|| Word {
                text: found.to_string(),
                ..Word::default()
            }))
            .collect(),
    };
    let texts: Vec<String> = handed.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return Takes::Nothing;
    };
    let program = super::token_basename(&texts[start]).to_ascii_lowercase();
    let rest = &handed[start + 1..];
    // A shell handed code and the file (`sh -c 'cat "$1"' _ {}`): what the
    // code does with it is read as handing it back. Code that names one
    // itself is a line of its own, read where it is handed on.
    if SHELLS.contains(&program.as_str())
        && rest
            .iter()
            .any(|word| short_flags(&word.text).is_some_and(|flags| flags.contains('c')))
    {
        return if found.is_some() {
            Takes::Value
        } else {
            Takes::Nothing
        };
    }
    match takes(&program, rest, Input::NoSecret, &[]) {
        Takes::Loaded | Takes::ReadIn => Takes::Nothing,
        taken => taken,
    }
}

/// The secrets file a command prints the name of, for the command it is
/// piped into: one `find` finds ([`find_secret`]); one `ls`, `echo` or
/// `printf` names; or one a search that prints the names of the files that
/// match (`grep -l`, `rg --files-with-matches`, `ag -g`) searches or looks
/// for in the folders it walks. Of several, one that is not a file of
/// `KEY=VALUE` lines.
fn names_printed(command: &Command) -> Option<String> {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let start = super::effective_command_index(&texts)?;
    let words = &command.words[start + 1..];
    let program = super::token_basename(&texts[start]).to_ascii_lowercase();
    match program.as_str() {
        "find" => find_secret(words),
        "ls" | "echo" | "printf" | "realpath" | "readlink" => {
            least_kept(words.iter().filter_map(word_secret))
        }
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" | "ag" | "ack" => {
            let search = Search::read(&program, words);
            if !search.lists {
                return None;
            }
            least_kept(
                search
                    .files
                    .iter()
                    .filter_map(|word| word_secret(word))
                    .chain(
                        search
                            .included
                            .iter()
                            .filter(|glob| !glob.starts_with('!'))
                            .filter_map(|glob| {
                                if names_a_secret(glob) {
                                    Some(glob.clone())
                                } else {
                                    glob_secret(glob)
                                }
                            }),
                    ),
            )
        }
        _ => None,
    }
}

/// Of the secrets files `found`, the first that is not a file of
/// `KEY=VALUE` lines, or else the first: a key's name or a mask hides
/// nothing of the others.
fn least_kept(found: impl Iterator<Item = String>) -> Option<String> {
    let mut first = None;
    for name in found {
        if secret_shape(&name) != Some(true) {
            return Some(name);
        }
        first.get_or_insert(name);
    }
    first
}

/// How `find`, run with `words`, takes a secrets file: a program it runs
/// (`-exec cat .env \;`) takes one its words name as written, for find
/// runs it for each file it finds, and one it finds as handed in place of
/// `{}` (`-name .env -exec cat {} +`).
fn find_takes(words: &[Word]) -> Takes {
    let found = find_secret(words);
    let mut at = 0;
    while let Some(word) = words.get(at) {
        at += 1;
        if !matches!(word.text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            continue;
        }
        let end = words[at..]
            .iter()
            .position(|word| word.text == ";" || word.text == "+")
            .map_or(words.len(), |place| at + place);
        let run = &words[at..end];
        let handed = std::iter::once(None).chain(found.as_deref().map(Some));
        for handed in handed {
            match runs_on(run, handed) {
                Takes::Nothing | Takes::Loaded | Takes::ReadIn => {}
                taken => return taken,
            }
        }
        at = end + 1;
    }
    Takes::Nothing
}

/// The secrets file a `find` run with `words` finds: a starting point that
/// names one, or a name test (`-name .env`, `-path '*/.env'`, `-name
/// '.en?'`) that matches one and is not negated (`! -name .env`). Of
/// several, one that is not a file of `KEY=VALUE` lines ([`least_kept`]).
fn find_secret(words: &[Word]) -> Option<String> {
    let mut found = Vec::new();
    let mut expression = false;
    let mut negated = false;
    for (at, word) in words.iter().enumerate() {
        let text = word.text.as_str();
        if !expression && (text.starts_with('-') || text == "(" || text == "!") {
            expression = true;
        }
        if !expression {
            found.extend(word_secret(word));
            continue;
        }
        if matches!(text, "!" | "-not") {
            negated = true;
            continue;
        }
        let test = matches!(
            text,
            "-name"
                | "-iname"
                | "-path"
                | "-ipath"
                | "-wholename"
                | "-iwholename"
                | "-lname"
                | "-ilname"
                | "-regex"
                | "-iregex"
        );
        if test && !negated {
            if let Some(value) = words.get(at + 1) {
                if names_a_secret(&value.text) {
                    found.push(value.text.clone());
                } else if !text.ends_with("regex") {
                    found.extend(glob_secret(&value.text));
                }
            }
        }
        negated = false;
    }
    least_kept(found.into_iter())
}

/// How `openssl`, run with `words`, takes a secrets file handed to it to
/// read (`-in`, an operand, its input): what it makes of it comes out
/// (`openssl base64 -in .env`, `openssl pkey -in k.key`), unless it is a
/// digest, prints no key (`-noout`, `-pubout` without `-text`) or writes it
/// to a file (`-out`). A key it only uses (`-inkey`, `-key`, `-signkey`) is
/// not read out.
fn openssl_takes(words: &[Word], on_input: bool) -> Takes {
    let texts: Vec<&str> = words.iter().map(|word| word.text.as_str()).collect();
    let Some(command) = texts.first() else {
        return Takes::Nothing;
    };
    if *command == "dgst"
        || ["sha", "md", "blake", "rmd", "sm3"]
            .iter()
            .any(|digest| command.starts_with(digest))
    {
        return Takes::Nothing;
    }
    let text = texts.contains(&"-text");
    if !text
        && texts
            .iter()
            .any(|word| matches!(*word, "-noout" | "-pubout"))
    {
        return Takes::Nothing;
    }
    if let Some(out) = texts.iter().position(|word| *word == "-out") {
        if texts
            .get(out + 1)
            .is_some_and(|file| !is_output_device(file))
        {
            return Takes::Nothing;
        }
    }
    let named = words.iter().enumerate().any(|(at, word)| {
        word_names_a_secret(word)
            && !at
                .checked_sub(1)
                .and_then(|before| texts.get(before))
                .is_some_and(|option| {
                    matches!(
                        *option,
                        "-inkey"
                            | "-key"
                            | "-signkey"
                            | "-CAkey"
                            | "-CA"
                            | "-cert"
                            | "-certfile"
                            | "-passin"
                            | "-passout"
                            | "-kfile"
                    )
                })
    });
    if on_input || named {
        Takes::Value
    } else {
        Takes::Nothing
    }
}

/// How an interpreter run as `program` with `words` takes a secrets file:
/// code on the line or on its input that names one (`open('.env')`,
/// `File.read(".env")`: whatever reads it), a
/// secrets file handed to the code or the script to read (`perl -pe1 .env`,
/// `python3 x.py .env`), or one on its input as the code itself (its errors
/// print the lines). Not a file it edits in place with code that prints,
/// runs and opens nothing (`perl -pi -e 's/a/b/' .env`), nor one it only
/// loads for the program (`node --env-file=.env app.js`).
fn interpreter_takes(program: &str, words: &[Word], on_input: bool, inputs: &[String]) -> Takes {
    let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let line_editor = matches!(base, "perl" | "ruby");
    let mut code: Vec<String> = Vec::new();
    let mut operands: Vec<&Word> = Vec::new();
    let mut in_place = false;
    let mut at = 0;
    let mut options = true;
    while let Some(word) = words.get(at) {
        at += 1;
        let text = word.text.as_str();
        if !options || text == "-" || !text.starts_with('-') {
            options = false;
            operands.push(word);
            continue;
        }
        if text == "--" {
            options = false;
            continue;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (name, glued) = long
                .split_once('=')
                .map_or((long, None), |(name, value)| (name, Some(value)));
            match name {
                "eval" | "print" => {
                    let value = glued.map(str::to_string).or_else(|| {
                        at += 1;
                        words.get(at - 1).map(|word| word.text.clone())
                    });
                    code.extend(value);
                }
                "env-file" | "env-file-if-exists" if glued.is_none() => at += 1,
                _ => {}
            }
            continue;
        }
        let flags = &text[1..];
        for (index, letter) in flags.char_indices() {
            let rest = &flags[index + letter.len_utf8()..];
            let is_code = match letter {
                'e' | 'E' => true,
                'c' => !line_editor,
                'r' => base == "php",
                'p' => matches!(base, "node" | "nodejs" | "bun" | "deno"),
                _ => false,
            };
            if is_code {
                let value = if rest.is_empty() {
                    at += 1;
                    words.get(at - 1).map(|word| word.text.clone())
                } else {
                    Some(rest.to_string())
                };
                code.extend(value);
                // `python3 -c CODE ARGS`: the words after the code are its
                // arguments.
                options = letter != 'c';
                break;
            }
            if letter == 'i' && line_editor {
                in_place = true;
                break;
            }
        }
    }
    if code.is_empty() && operands.first().is_none_or(|word| word.text == "-") {
        code.extend(inputs.iter().cloned());
    }
    // Code that names a secrets file is taken as reading it: a reader the
    // guard has no entry for (`File.read`, `IO.read`, `Path(...).read_text()`,
    // `dotenv_values(...)`) reads it all the same. Fails closed.
    let opens_one = code.iter().any(|code| names_a_secret(code));
    let code_keeps_it = in_place
        && !code.iter().any(|code| {
            let lower = code.to_ascii_lowercase();
            [
                "print", "say", "warn", "die", "stderr", "stdout", "system", "exec", "open", "`",
                "qx", "syswrite", "puts", "$stdout", "$stderr",
            ]
            .iter()
            .any(|shows| lower.contains(shows))
        });
    let handed_one = !code_keeps_it && operands.iter().copied().any(word_names_a_secret);
    if opens_one || handed_one || on_input {
        Takes::Value
    } else {
        Takes::Nothing
    }
}

/// Whether what command `at` of `read` prints comes back: through every
/// command of its pipeline, up to one that stops it (a count, a digest, a
/// search that prints no line; and where `env_lines`, what comes out of
/// command `at` being the lines of a file of `KEY=VALUE` lines, each
/// whole, a names-only cut or a mask, so long as every command between
/// keeps the lines whole). One that sends it on or copies it out on the
/// way (`tee /dev/stderr`, `curl -T -`) hands it back whatever comes
/// after. Written to a file it is a copy of the secret, and is taken as
/// coming back. Where `captured`, what the pipeline prints at its end is
/// captured by the substitution the line stands in, and comes back only
/// written to a file.
fn output_comes_back(read: &Line, at: usize, env_lines: bool, captured: bool) -> bool {
    let mut at = at;
    let mut env_lines = env_lines;
    // Its output sent elsewhere before any pipe (`cat .env >&2 | wc -l`,
    // `> /dev/stderr`, `> /tmp/copy`): `ssh` hands the error output back,
    // and a file is a copy of the secret.
    if read.commands[at].stdout_away {
        return true;
    }
    while read.commands[at].piped {
        let Some(next) = read.commands.get(at + 1) else {
            return true;
        };
        if passes_it_on(next) {
            return true;
        }
        if stops_the_value(next, env_lines) {
            return false;
        }
        if next.stdout_away {
            return true;
        }
        env_lines = env_lines && command_keeps_lines_whole(next);
        at += 1;
    }
    !captured || read.commands[at].writes_file
}

/// [`keeps_lines_whole`] for a command as the line writes it.
fn command_keeps_lines_whole(command: &Command) -> bool {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    super::effective_command_index(&texts).is_some_and(|start| {
        keeps_lines_whole(
            &super::token_basename(&texts[start]).to_ascii_lowercase(),
            &command.words[start + 1..],
        )
    })
}

/// Whether `program`, run with `words`, prints each line it prints whole,
/// as it read it, at most with something put in front (`cat`, `sort`,
/// `uniq -c`, `head -n 3`, `nl`, a search that prints the lines it finds):
/// a key's name cut from such a line, or the line masked from its first
/// `=`, still hides the value. Not a program that makes other text of it
/// (`base64`, `xxd`, `rev`, `fold`, `tr`, `grep -o`, `head -c`), whose
/// lines may hold the value with no `=` before it.
fn keeps_lines_whole(program: &str, words: &[Word]) -> bool {
    match program {
        "cat" | "tac" | "sort" | "uniq" | "nl" | "less" | "more" | "tee" => true,
        // Bytes, not lines: `head -c 40` may start or end inside a value.
        "head" | "tail" => !words.iter().any(|word| {
            let text = word.text.as_str();
            text.starts_with("--bytes")
                || short_flags(text).is_some_and(|flags| {
                    flags
                        .chars()
                        .take_while(|letter| *letter != 'n')
                        .any(|letter| letter == 'c')
                        || flags.ends_with(['c', 'b'])
                })
                || (text.starts_with('+') && text.len() > 1 && text.ends_with(['c', 'b']))
        }),
        // Only the parts that match (`-o`), or text put in place of them.
        "grep" | "egrep" | "fgrep" | "zgrep" => !words.iter().any(|word| {
            let text = word.text.as_str();
            text == "--only-matching"
                || short_flags(text).is_some_and(|flags| {
                    flags
                        .chars()
                        .take_while(|letter| !"efmABCdD".contains(*letter))
                        .any(|letter| letter == 'o')
                })
        }),
        _ => false,
    }
}

/// Whether `command`, handed a value on its input, sends it on or copies it
/// out whatever it prints: a network client, `tee` writing it to a file, or
/// a program handed a device that is the output (`tee /dev/stderr`, `dd
/// of=/dev/tty`).
fn passes_it_on(command: &Command) -> bool {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return false;
    };
    let program = super::token_basename(&texts[start]).to_ascii_lowercase();
    let words = &texts[start + 1..];
    SENDERS.contains(&program.as_str())
        || (CLOUD_COPIERS.contains(&program.as_str())
            && words.iter().any(|word| word == "-" || word == "rcat"))
        || words.iter().any(|word| is_output_device(word))
        || (program == "tee"
            && words
                .iter()
                .any(|word| !word.starts_with('-') && word != "/dev/null"))
}

/// Whether `command`, handed a value on its input, prints none of it;
/// `env_lines`: what it is handed is the lines of a file of `KEY=VALUE`
/// lines, each whole, where a key's name or a mask hides the value.
fn stops_the_value(command: &Command, env_lines: bool) -> bool {
    let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
    let Some(start) = super::effective_command_index(&texts) else {
        return false;
    };
    let program = super::token_basename(&texts[start]).to_ascii_lowercase();
    let words = &command.words[start + 1..];
    match program.as_str() {
        "grep" | "egrep" | "fgrep" | "zgrep" | "rg" | "ag" | "ack" => {
            Search::read(&program, words).quiet
        }
        "cut" => env_lines && Cut::read(words).names_only(),
        "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk" => {
            env_lines && Awk::read(words).names_only()
        }
        "sed" | "gsed" => {
            let sed = Sed::read(words);
            !sed.in_place && sed.hides_values(env_lines)
        }
        _ => STOPS.contains(&program.as_str()),
    }
}

/// Whether a word names a secrets file the guard knows (`.env`,
/// `.aws/credentials`, a private key; never a template such as
/// `.env.example`), alone or inside a larger word (`--env-file=/x/.env`,
/// `-d @/x/.env`, `open('/x/.env')`).
fn names_a_secret(text: &str) -> bool {
    text.split(['=', '@', '(', ')', ',', '\'', '"', '<', '>', ' '])
        .any(|piece| !piece.is_empty() && super::check_sensitive_path(piece).is_some())
}

/// Whether a word of a command names a secrets file: written out
/// ([`names_a_secret`]), or a pattern the shell matches against the names
/// of a folder that could match one ([`word_secret`]).
fn word_names_a_secret(word: &Word) -> bool {
    word_secret(word).is_some()
}

/// The secrets file a word names: its text when that names one, or for a
/// pattern the shell expands (`/srv/app/.en?`, `~/.ssh/id_*`) the path of
/// a secrets file it could match.
fn word_secret(word: &Word) -> Option<String> {
    if names_a_secret(&word.text) {
        return Some(word.text.clone());
    }
    if !word.has(Mark::Pattern) {
        return None;
    }
    let chars: Vec<char> = word.text.chars().collect();
    if chars.len() != word.marks.len() {
        return None;
    }
    pattern_secret(&chars, &word.marks)
}

/// [`pattern_secret`] for a pattern a program matches itself (`find -name
/// '.en?'`, `grep --include='.en?'`): `*`, `?` and a bracket expression
/// are its pattern characters, whatever quotes the line put around them.
fn glob_secret(text: &str) -> Option<String> {
    let mut chars = Vec::new();
    let mut marks = Vec::new();
    let mut bracket = false;
    let mut letters = text.chars();
    while let Some(c) = letters.next() {
        if c == '\\' && !bracket {
            if let Some(next) = letters.next() {
                chars.push(next);
                marks.push(Mark::Plain);
            }
            continue;
        }
        let pattern = bracket || matches!(c, '*' | '?' | '[');
        if c == '[' && !bracket {
            bracket = true;
        } else if c == ']' && bracket {
            bracket = false;
        }
        chars.push(c);
        marks.push(if pattern { Mark::Pattern } else { Mark::Plain });
    }
    pattern_secret(&chars, &marks)
}

/// The path of a secrets file the guard knows that a pattern could match,
/// in the folder the pattern writes out: a name it could be whole (`.en?`,
/// `id_*`; a leading dot only where the pattern writes one, as the shell
/// matches), or a name it could end with (`server.ke?`, `*.pe?`). One that
/// is not a file of `KEY=VALUE` lines comes before a `.env` the pattern
/// could match as well (`*.?[en]?` gives a `.pem`): a key's name or a mask
/// hides nothing of it. A pattern with fewer than two characters written
/// out (`*`, `*.*`) is taken to match whatever a folder holds, and to name
/// nothing in particular.
fn pattern_secret(chars: &[char], marks: &[Mark]) -> Option<String> {
    let start = chars
        .iter()
        .zip(marks)
        .rposition(|(c, mark)| *c == '/' && *mark == Mark::Plain)
        .map_or(0, |at| at + 1);
    let (name, name_marks) = (&chars[start..], &marks[start..]);
    if !name_marks.contains(&Mark::Pattern)
        || name
            .iter()
            .zip(name_marks)
            .filter(|(c, mark)| **mark == Mark::Plain && !c.is_whitespace())
            .count()
            < 2
    {
        return None;
    }
    let folder: String = chars[..start].iter().collect();
    let dot_written = name.first() == Some(&'.') && name_marks.first() == Some(&Mark::Plain);
    let starts = token_starts(name, name_marks);
    let fits = |candidate: &str| {
        let path = format!("{folder}{candidate}");
        super::check_sensitive_path(&path).is_some().then_some(path)
    };
    let (env, others): (Vec<&str>, Vec<&str>) = super::SENSITIVE_PATHS
        .iter()
        .copied()
        .filter(|secret| !secret.ends_with('/'))
        .partition(|secret| *secret == ".env");
    others.into_iter().chain(env).find_map(|secret| {
        let last = secret.rsplit('/').next().unwrap_or(secret);
        if (dot_written || !last.starts_with('.'))
            && super::glob_names::could_be(name, name_marks, last)
        {
            if let Some(path) = fits(last) {
                return Some(path);
            }
        }
        let ends_with = last.starts_with('.')
            && (super::glob_names::could_be(name, name_marks, &format!("x{last}"))
                || starts.iter().any(|&at| {
                    at > 0 && super::glob_names::could_be(&name[at..], &name_marks[at..], last)
                }));
        if ends_with {
            return fits(&format!("x{last}"));
        }
        None
    })
}

/// Where each piece of a pattern starts: a character, or a bracket
/// expression or a brace group whole.
fn token_starts(name: &[char], marks: &[Mark]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut bracket = false;
    let mut braces = 0usize;
    for (at, (c, mark)) in name.iter().zip(marks).enumerate() {
        if !bracket && braces == 0 {
            starts.push(at);
        }
        if *mark != Mark::Pattern {
            continue;
        }
        match c {
            '[' if !bracket => bracket = true,
            ']' if bracket => bracket = false,
            '{' if !bracket => braces += 1,
            '}' if !bracket && braces > 0 => braces -= 1,
            _ => {}
        }
    }
    starts
}

/// Whether one of `files` names a secrets file, or the program reads its
/// input (no file named) and a secrets file is there.
fn reads_a_secret(files: &[&Word], on_input: bool) -> bool {
    let reads_input = files.is_empty() || files.iter().any(|word| word.text == "-");
    (on_input && reads_input) || files.iter().copied().any(word_names_a_secret)
}

/// Whether a network client is handed a secrets file to send: after an
/// `@` (`-d @.env`, `-F f=@.env`), or as the file to upload (`-T`,
/// `--upload-file`, `--post-file`, `--body-file`).
fn sends_a_secret(words: &[Word]) -> bool {
    words.iter().enumerate().any(|(at, word)| {
        let text = word.text.as_str();
        let after_at = text
            .split('@')
            .skip(1)
            .any(|piece| super::check_sensitive_path(piece).is_some());
        let uploads = |option: &str| {
            matches!(
                option,
                "-T" | "--upload-file" | "--post-file" | "--body-file"
            )
        };
        let glued = text
            .split_once('=')
            .is_some_and(|(option, file)| uploads(option) && names_a_secret(file))
            || text
                .strip_prefix("-T")
                .is_some_and(|file| !file.is_empty() && names_a_secret(file));
        let next = uploads(text)
            && words
                .get(at + 1)
                .is_some_and(|file| names_a_secret(&file.text));
        after_at || glued || next
    })
}

/// Whether a word names a path on another host the way `scp`, `rsync` and
/// `sftp` write one: `host:path`, `user@host:path`, `rsync://host/path`.
fn names_another_host(text: &str) -> bool {
    if text.starts_with('-') {
        return false;
    }
    if text.starts_with("rsync://") || text.starts_with("scp://") || text.starts_with("sftp://") {
        return true;
    }
    text.split_once(':')
        .is_some_and(|(host, _)| !host.is_empty() && !host.contains('/') && !host.contains('='))
}

/// Whether a word names the output itself: `/dev/stdout`, `/dev/stderr`,
/// the terminal, or descriptor 1 or 2.
fn is_output_device(text: &str) -> bool {
    let path = text.rsplit_once('=').map_or(text, |(_, path)| path);
    matches!(
        path,
        "/dev/stdout" | "/dev/stderr" | "/dev/tty" | "/dev/fd/1" | "/dev/fd/2"
    ) || path.starts_with("/proc/self/fd/")
}

/// Whether a line copies a secrets file of another host to this one:
/// `scp h:/srv/app/.env .`, `rsync h:/srv/app/.env ./`, `sftp h:/srv/.env`.
fn copies_a_secret_here(line: &str) -> bool {
    read_line(line).commands.iter().any(|command| {
        let texts: Vec<String> = command.words.iter().map(|word| word.text.clone()).collect();
        let Some(start) = program_index(&texts) else {
            return false;
        };
        let program = super::token_basename(&texts[start]).to_ascii_lowercase();
        COPIERS.contains(&program.as_str())
            && copy_operands(&program, &command.words[start + 1..])
                .0
                .iter()
                .any(|source| secret_on_another_host(source))
    })
}

/// Whether a copy's operand names a secrets file on another host
/// (`h:/srv/app/.env`).
fn secret_on_another_host(operand: &str) -> bool {
    names_another_host(operand)
        && operand
            .split_once(':')
            .is_some_and(|(_, path)| names_a_secret(path))
}

/// The operands of a copy by `program` (`scp`, `rsync`, `sftp`): the files
/// it copies, and where they go. `sftp HOST:FILE [DIR]` fetches its first
/// operand; `scp` and `rsync` copy every operand but the last to the last.
/// The value of an option that takes one is no operand.
fn copy_operands<'w>(program: &str, words: &'w [Word]) -> (Vec<&'w str>, Option<&'w str>) {
    let valued = super::ssh_options(program).map_or("efTBM", |options| options.valued);
    let mut operands = Vec::new();
    let mut at = 0;
    let mut options = true;
    while let Some(word) = words.get(at) {
        at += 1;
        let text = word.text.as_str();
        if options && text == "--" {
            options = false;
            continue;
        }
        if options && text.starts_with("--") {
            continue;
        }
        if let Some(flags) = short_flags(text).filter(|_| options) {
            for (index, letter) in flags.char_indices() {
                if valued.contains(letter) {
                    if flags[index + letter.len_utf8()..].is_empty() {
                        at += 1;
                    }
                    break;
                }
            }
            continue;
        }
        operands.push(text);
    }
    if program == "sftp" {
        let mut operands = operands.into_iter();
        let source = operands.next();
        return (source.into_iter().collect(), operands.next());
    }
    match operands.split_last() {
        Some((destination, sources)) if !sources.is_empty() => {
            (sources.to_vec(), Some(*destination))
        }
        _ => (Vec::new(), None),
    }
}

/// The letters of a cluster of short options (`-rIl` gives `rIl`), or
/// `None` for an operand or a long option.
fn short_flags(text: &str) -> Option<&str> {
    text.strip_prefix('-')
        .filter(|flags| !flags.is_empty() && !flags.starts_with('-'))
}

/// A search (`grep`, `rg`, `ag`, `ack`) as its words read: whether it prints
/// only a count, the names of the files that match, or nothing, and the
/// files it reads (its pattern is no file).
struct Search<'a> {
    quiet: bool,
    /// It prints the names of files (`grep -l`, `rg --files`, `ag -g`).
    lists: bool,
    files: Vec<&'a Word>,
    /// A file of patterns it opens (`-f FILE`).
    pattern_files: Vec<&'a Word>,
    /// The names it searches for in the folders it walks
    /// (`--include=.env`, `rg -g .env`, `ag -G '\.env$'`), or whose names
    /// it prints (`ag -g '\.env$'`, `ack -g '\.env$'`); one excluded (`rg
    /// -g '!.env'`) does not count.
    included: Vec<String>,
}

/// How a search program reads its options, program by program. A letter or
/// a long option in none of these lists is read as taking no value and
/// printing the lines found: read wrongly as taking a value it would
/// swallow the pattern and leave a file it reads as the pattern, and read
/// wrongly as printing none it would hide the lines it prints. So a list
/// holds only what that program's documented options say, and a letter
/// whose value is optional (`ack -C [N]`, `ag -A [N]`) is in none.
struct SearchOptions {
    /// Letters that take a value.
    valued: &'static str,
    /// Letters by which it prints no line found: a count, the names of
    /// files, or nothing.
    quiet: &'static str,
    /// Of those, the letters by which it prints the names of files.
    lists: &'static str,
    /// The letter whose value is a pattern (`-e`), and the one whose value
    /// is a file of patterns (`-f`).
    pattern: Option<char>,
    pattern_file: Option<char>,
    /// Letters whose value is a name it looks for in the folders it walks
    /// (`rg -g`, `ag -G`), and of those the ones by which it prints the
    /// names that match in place of searching (`ag -g`).
    names: &'static str,
    names_listed: &'static str,
    /// The letter by which it takes no pattern and prints the names of the
    /// files it would search (`ack -f`), and the one by which its pattern
    /// is a name whose files it prints (`ack -g`).
    no_pattern: Option<char>,
    pattern_names: Option<char>,
    /// Long options, by the same lists.
    valued_long: &'static [&'static str],
    quiet_long: &'static [&'static str],
    lists_long: &'static [&'static str],
    pattern_long: &'static [&'static str],
    pattern_file_long: &'static [&'static str],
    names_long: &'static [&'static str],
    no_pattern_long: &'static [&'static str],
}

/// GNU grep (and `egrep`, `fgrep`, `zgrep`, which hand it their options).
const GREP_OPTIONS: SearchOptions = SearchOptions {
    valued: "efmABCdD",
    quiet: "lLcq",
    lists: "lL",
    pattern: Some('e'),
    pattern_file: Some('f'),
    names: "",
    names_listed: "",
    no_pattern: None,
    pattern_names: None,
    valued_long: &[
        "regexp",
        "file",
        "max-count",
        "after-context",
        "before-context",
        "context",
        "directories",
        "devices",
        "binary-files",
        "label",
        "include",
        "exclude",
        "exclude-dir",
        "exclude-from",
    ],
    quiet_long: &[
        "files-with-matches",
        "files-without-match",
        "count",
        "quiet",
        "silent",
    ],
    lists_long: &["files-with-matches", "files-without-match"],
    pattern_long: &["regexp"],
    pattern_file_long: &["file"],
    names_long: &["include"],
    no_pattern_long: &[],
};

/// ripgrep: `-L` follows links, `-u` searches more files, `-r` replaces
/// what matches, `-d` sets the depth.
const RG_OPTIONS: SearchOptions = SearchOptions {
    valued: "ABCEMTdefgjmrt",
    quiet: "clq",
    lists: "l",
    pattern: Some('e'),
    pattern_file: Some('f'),
    names: "g",
    names_listed: "",
    no_pattern: None,
    pattern_names: None,
    valued_long: &[
        "regexp",
        "file",
        "max-count",
        "after-context",
        "before-context",
        "context",
        "glob",
        "iglob",
        "type",
        "type-not",
        "type-add",
        "replace",
        "max-columns",
        "max-depth",
        "max-filesize",
        "threads",
        "encoding",
        "pre",
        "pre-glob",
        "sort",
        "sortr",
        "ignore-file",
        "path-separator",
        "context-separator",
        "color",
        "colors",
    ],
    quiet_long: &[
        "files-with-matches",
        "files-without-match",
        "count",
        "count-matches",
        "quiet",
        "files",
    ],
    lists_long: &["files-with-matches", "files-without-match", "files"],
    pattern_long: &["regexp"],
    pattern_file_long: &["file"],
    names_long: &["glob", "iglob"],
    no_pattern_long: &["files"],
};

/// The Silver Searcher: `-r` recurses, `-t` searches every text file, `-f`
/// follows links, `--silent` hides its own messages and not the lines it
/// finds, `-g PATTERN` prints the names of the files that match.
const AG_OPTIONS: SearchOptions = SearchOptions {
    valued: "GgmpW",
    quiet: "cgLl",
    lists: "gLl",
    pattern: None,
    pattern_file: None,
    names: "Gg",
    names_listed: "g",
    no_pattern: None,
    pattern_names: None,
    valued_long: &[
        "max-count",
        "file-search-regex",
        "ignore",
        "ignore-dir",
        "depth",
        "pager",
        "path-to-ignore",
        "workers",
        "width",
    ],
    quiet_long: &["files-with-matches", "files-without-matches", "count"],
    lists_long: &["files-with-matches", "files-without-matches"],
    pattern_long: &[],
    pattern_file_long: &[],
    names_long: &["file-search-regex"],
    no_pattern_long: &[],
};

/// ack: `-r` recurses, `-f` prints the files it would search and takes no
/// pattern, `-g` prints the names of the files its pattern matches.
const ACK_OPTIONS: SearchOptions = SearchOptions {
    valued: "ABmtT",
    quiet: "cfgLl",
    lists: "fgLl",
    pattern: None,
    pattern_file: None,
    names: "",
    names_listed: "",
    no_pattern: Some('f'),
    pattern_names: Some('g'),
    valued_long: &[
        "match",
        "after-context",
        "before-context",
        "max-count",
        "type",
        "ignore-dir",
        "ignore-file",
        "files-from",
        "output",
        "pager",
    ],
    quiet_long: &["files-with-matches", "files-without-matches", "count"],
    lists_long: &["files-with-matches", "files-without-matches"],
    pattern_long: &["match"],
    pattern_file_long: &[],
    names_long: &[],
    no_pattern_long: &[],
};

impl<'a> Search<'a> {
    fn read(program: &str, words: &'a [Word]) -> Self {
        let options = match program {
            "rg" => &RG_OPTIONS,
            "ag" => &AG_OPTIONS,
            "ack" => &ACK_OPTIONS,
            _ => &GREP_OPTIONS,
        };
        let mut search = Search {
            quiet: false,
            lists: false,
            files: Vec::new(),
            pattern_files: Vec::new(),
            included: Vec::new(),
        };
        let mut pattern_given = false;
        let mut pattern_names = false;
        let mut operands: Vec<&Word> = Vec::new();
        let mut at = 0;
        let mut ended = false;
        while let Some(word) = words.get(at) {
            at += 1;
            let text = word.text.as_str();
            if ended || text == "-" || !text.starts_with('-') {
                operands.push(word);
                continue;
            }
            if text == "--" {
                ended = true;
                continue;
            }
            if let Some(long) = text.strip_prefix("--") {
                let (name, glued) = long
                    .split_once('=')
                    .map_or((long, None), |(name, value)| (name, Some(value)));
                search.quiet |= options.quiet_long.contains(&name);
                search.lists |= options.lists_long.contains(&name);
                pattern_given |= options.no_pattern_long.contains(&name);
                if !options.valued_long.contains(&name) {
                    continue;
                }
                let value = match glued {
                    Some(value) => Some(value.to_string()),
                    None => {
                        at += 1;
                        words.get(at - 1).map(|word| word.text.clone())
                    }
                };
                if options.pattern_long.contains(&name) {
                    pattern_given = true;
                }
                if options.pattern_file_long.contains(&name) {
                    pattern_given = true;
                    match glued {
                        None => search.pattern_files.extend(words.get(at - 1)),
                        Some(file) if names_a_secret(file) => search.pattern_files.push(word),
                        Some(_) => {}
                    }
                }
                if options.names_long.contains(&name) {
                    search.included.extend(value);
                }
                continue;
            }
            let flags = &text[1..];
            for (index, letter) in flags.char_indices() {
                search.quiet |= options.quiet.contains(letter);
                search.lists |= options.lists.contains(letter);
                if options.no_pattern == Some(letter) {
                    pattern_given = true;
                }
                if options.pattern_names == Some(letter) {
                    pattern_names = true;
                }
                if !options.valued.contains(letter) {
                    continue;
                }
                let rest = &flags[index + letter.len_utf8()..];
                let value = if rest.is_empty() {
                    at += 1;
                    words.get(at - 1)
                } else {
                    None
                };
                if options.pattern == Some(letter) {
                    pattern_given = true;
                }
                if options.pattern_file == Some(letter) {
                    pattern_given = true;
                    if let Some(file) = value {
                        search.pattern_files.push(file);
                    } else if names_a_secret(rest) {
                        search.pattern_files.push(word);
                    }
                }
                if options.names.contains(letter) {
                    search.included.extend(match value {
                        Some(name) => Some(name.text.clone()),
                        None => (!rest.is_empty()).then(|| rest.to_string()),
                    });
                }
                // `ag -g PATTERN` prints the names that match: its value is
                // the pattern.
                if options.names_listed.contains(letter) {
                    pattern_given = true;
                }
                break;
            }
        }
        if !pattern_given && !operands.is_empty() {
            let pattern = operands.remove(0);
            // `ack -g PATTERN` prints the names of the files that match.
            if pattern_names {
                search.included.push(pattern.text.clone());
            }
        }
        search.files = operands;
        search
    }

    /// Whether it opens a secrets file: one it searches, one it searches
    /// for in the folders it walks, a file of patterns, or its input when
    /// it names no file.
    fn reads_a_secret(&self, on_input: bool) -> bool {
        reads_a_secret(&self.files, on_input)
            || self
                .pattern_files
                .iter()
                .any(|word| names_a_secret(&word.text))
            || self.included.iter().any(|glob| {
                !glob.starts_with('!') && (names_a_secret(glob) || glob_secret(glob).is_some())
            })
    }
}

/// `cut` as its words read.
struct Cut<'a> {
    delimiter: Option<String>,
    fields: Option<String>,
    /// Bytes, characters, `--complement`, or an option not read here.
    other: bool,
    files: Vec<&'a Word>,
}

impl<'a> Cut<'a> {
    fn read(words: &'a [Word]) -> Self {
        let mut cut = Cut {
            delimiter: None,
            fields: None,
            other: false,
            files: Vec::new(),
        };
        let mut at = 0;
        let mut options = true;
        while let Some(word) = words.get(at) {
            at += 1;
            let text = word.text.as_str();
            if !options || text == "-" || !text.starts_with('-') {
                cut.files.push(word);
                continue;
            }
            if text == "--" {
                options = false;
                continue;
            }
            if let Some(long) = text.strip_prefix("--") {
                let (name, glued) = long.split_once('=').map_or((long, None), |(name, value)| {
                    (name, Some(value.to_string()))
                });
                let mut value = || {
                    glued.clone().or_else(|| {
                        at += 1;
                        words.get(at - 1).map(|word| word.text.clone())
                    })
                };
                match name {
                    "delimiter" => cut.delimiter = value(),
                    "fields" => cut.fields = value(),
                    "output-delimiter" => {
                        value();
                    }
                    "only-delimited" | "zero-terminated" => {}
                    _ => cut.other = true,
                }
                continue;
            }
            let flags = &text[1..];
            for (index, letter) in flags.char_indices() {
                match letter {
                    's' | 'z' | 'n' => {}
                    'd' | 'f' | 'b' | 'c' => {
                        let rest = &flags[index + 1..];
                        let value = if rest.is_empty() {
                            at += 1;
                            words.get(at - 1).map(|word| word.text.clone())
                        } else {
                            Some(rest.to_string())
                        };
                        match letter {
                            'd' => cut.delimiter = value,
                            'f' => cut.fields = value,
                            _ => cut.other = true,
                        }
                        break;
                    }
                    _ => {
                        cut.other = true;
                        break;
                    }
                }
            }
        }
        cut
    }

    /// Whether it prints only what comes before the first `=` of each line:
    /// the names of the keys (`cut -d= -f1`). A line with no `=` is printed
    /// whole, which in a file of keys is a comment or a blank.
    fn names_only(&self) -> bool {
        !self.other
            && self.delimiter.as_deref() == Some("=")
            && self
                .fields
                .as_deref()
                .is_some_and(|fields| fields.split(',').all(|field| matches!(field, "1" | "1-1")))
    }
}

/// `awk` as its words read.
struct Awk<'a> {
    /// The field separator `-F` or `-v FS=` sets before the program runs.
    separator: Option<String>,
    /// The program written on the line; `None` when it comes from a file.
    program: Option<String>,
    /// Its operands after the program, in order: the files it reads, and
    /// the assignments made when it reaches them (`FS==`).
    operands: Vec<AwkOperand>,
    files: Vec<&'a Word>,
    /// `-v` or an operand sets how input splits into records or fields
    /// other than by `FS` (`RS`, `FPAT`, `FIELDWIDTHS`).
    splits_otherwise: bool,
}

/// An operand of `awk` after its program.
enum AwkOperand {
    /// A file it reads (`-` for its input).
    File,
    /// A variable set before the next file is read (`FS==`).
    Set(String, String),
}

/// Variables that change how `awk` splits its input into records or
/// fields, other than `FS`.
const AWK_SPLITTERS: &[&str] = &["RS", "FPAT", "FIELDWIDTHS"];

impl<'a> Awk<'a> {
    fn read(words: &'a [Word]) -> Self {
        let mut awk = Awk {
            separator: None,
            program: None,
            operands: Vec::new(),
            files: Vec::new(),
            splits_otherwise: false,
        };
        let mut from_file = false;
        let mut at = 0;
        let mut options = true;
        let assignment = |text: &str| -> Option<(String, String)> {
            text.split_once('=')
                .filter(|(name, _)| {
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .map(|(name, value)| (name.to_string(), value.to_string()))
        };
        while let Some(word) = words.get(at) {
            at += 1;
            let text = word.text.as_str();
            if options && text == "--" {
                options = false;
                continue;
            }
            if options && text.starts_with('-') && text != "-" {
                let letter = text[1..].chars().next().unwrap_or('-');
                let rest = &text[1 + letter.len_utf8()..];
                let mut value = || {
                    if rest.is_empty() {
                        at += 1;
                        words.get(at - 1).map(|word| word.text.clone())
                    } else {
                        Some(rest.to_string())
                    }
                };
                match letter {
                    'F' => awk.separator = value(),
                    'v' => match value().as_deref().and_then(assignment) {
                        Some((name, set)) if name == "FS" => awk.separator = Some(set),
                        Some((name, _)) if AWK_SPLITTERS.contains(&name.as_str()) => {
                            awk.splits_otherwise = true;
                        }
                        Some(_) => {}
                        None => awk.splits_otherwise = true,
                    },
                    _ => {
                        // `-f FILE`, `-E FILE`, a long option: the program
                        // is not read here.
                        value();
                        from_file = true;
                    }
                }
                continue;
            }
            options = false;
            if awk.program.is_none() && !from_file {
                awk.program = Some(text.to_string());
                continue;
            }
            match assignment(text) {
                Some((name, set)) => awk.operands.push(AwkOperand::Set(name, set)),
                None => {
                    awk.operands.push(AwkOperand::File);
                    awk.files.push(word);
                }
            }
        }
        if from_file {
            awk.program = None;
        }
        awk
    }

    /// Whether it prints only the first field of each line split at `=`
    /// (`awk -F= '{print $1}'`): the names of the keys. Every file, and
    /// its input when it names none, is split into lines (no `RS`, `FPAT`
    /// or `FIELDWIDTHS` set anywhere) and at `=` (by `-F`, `-v`, an
    /// operand before the file, or `FS = "="` in a `BEGIN` rule; `FS` set
    /// to anything else, or anywhere else, may split a line elsewhere).
    /// Every rule has an action, no field but `$1` is named, `print` is
    /// never bare (which prints the line), nothing rewrites the line
    /// (`sub`, `gsub`, `gensub`, setting `NF`), and the program reads no
    /// more input, runs nothing and loads no code (`getline`, `system`,
    /// `@include`).
    fn names_only(&self) -> bool {
        let Some(program) = self.program.as_deref() else {
            return false;
        };
        if self.splits_otherwise {
            return false;
        }
        // The program outside its strings, each string written `"N"`, its
        // text in `strings[N]`: a string's text prints as it is.
        let mut code = String::with_capacity(program.len());
        let mut strings: Vec<String> = Vec::new();
        let mut string: Option<String> = None;
        let mut escaped = false;
        for c in program.chars() {
            if let Some(text) = string.as_mut() {
                if escaped {
                    escaped = false;
                    text.push(c);
                } else if c == '\\' {
                    escaped = true;
                    text.push(c);
                } else if c == '"' {
                    code.push_str(&format!("\"{}\"", strings.len()));
                    strings.extend(string.take());
                } else {
                    text.push(c);
                }
                continue;
            }
            if c == '"' {
                string = Some(String::new());
                continue;
            }
            code.push(c);
        }
        if string.is_some() {
            return false;
        }
        static REWRITES: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let rewrites = REWRITES.get_or_init(|| {
            regex::Regex::new(concat!(
                r"\b(?:RS|FPAT|FIELDWIDTHS)\b|\b(?:sub|gsub|gensub)\s*\(",
                r"|\bNF\s*(?:[-+*/%^]?=[^=]|\+\+|--)|(?:\+\+|--)\s*NF\b|@",
            ))
            .expect("static awk rewrite regex")
        });
        if rewrites.is_match(&code) {
            return false;
        }
        // `FS = "="` in a `BEGIN` rule splits every file at `=` from its
        // first line; `FS` named anywhere else, or set to anything else,
        // may not.
        static NAMES_FS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        static SETS_FS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let names_fs =
            NAMES_FS.get_or_init(|| regex::Regex::new(r"\bFS\b").expect("static awk FS regex"));
        let sets_fs = SETS_FS.get_or_init(|| {
            regex::Regex::new(r#"^FS\s*=\s*"(\d+)""#).expect("static awk FS set regex")
        });
        let begin = begin_rules(&code);
        let mut separator = self.separator.clone();
        for found in names_fs.find_iter(&code) {
            let sets_eq = sets_fs
                .captures(&code[found.start()..])
                .and_then(|set| set.get(1))
                .and_then(|index| index.as_str().parse::<usize>().ok())
                .is_some_and(|index| strings.get(index).is_some_and(|text| text == "="));
            let in_begin = begin
                .iter()
                .any(|rule| rule.start < found.start() && found.start() < rule.end);
            if !(sets_eq && in_begin) {
                return false;
            }
            separator = Some("=".to_string());
        }
        let mut reads = false;
        for operand in &self.operands {
            match operand {
                AwkOperand::Set(name, set) if name == "FS" => separator = Some(set.clone()),
                AwkOperand::Set(name, _) if AWK_SPLITTERS.contains(&name.as_str()) => {
                    return false;
                }
                AwkOperand::Set(..) => {}
                AwkOperand::File => {
                    reads = true;
                    if separator.as_deref() != Some("=") {
                        return false;
                    }
                }
            }
        }
        if !reads && separator.as_deref() != Some("=") {
            return false;
        }
        // Every `$` is `$1`, and not `$10` or `$1x`.
        let bytes = code.as_bytes();
        for (at, byte) in bytes.iter().enumerate() {
            if *byte != b'$' {
                continue;
            }
            let first = bytes.get(at + 1) == Some(&b'1');
            let ends = bytes
                .get(at + 2)
                .is_none_or(|next| !(next.is_ascii_alphanumeric() || *next == b'_'));
            if !(first && ends) {
                return false;
            }
        }
        static BARE_PRINT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let bare = BARE_PRINT.get_or_init(|| {
            regex::Regex::new(r"\bprintf?\s*(?:$|[;}>|\n])").expect("static awk print regex")
        });
        if bare.is_match(&code)
            || ["getline", "system", "ENVIRON"]
                .iter()
                .any(|name| code.contains(name))
        {
            return false;
        }
        // Every rule has an action: outside the braces, a pattern is always
        // followed by `{`, and nothing stands after the last `}`.
        let mut depth = 0usize;
        let mut pending = false;
        let mut actions = 0usize;
        for c in code.chars() {
            match c {
                '{' => {
                    depth += 1;
                    pending = false;
                }
                '}' => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                    if depth == 0 {
                        actions += 1;
                    }
                }
                ';' | '\n' if depth == 0 => {
                    if pending {
                        return false;
                    }
                }
                c if depth == 0 && !c.is_whitespace() => pending = true,
                _ => {}
            }
        }
        depth == 0 && !pending && actions > 0
    }
}

/// Where the actions of the `BEGIN` rules of an `awk` program stand in
/// `code`, from the `{` to the `}` that closes it.
fn begin_rules(code: &str) -> Vec<std::ops::Range<usize>> {
    let mut rules = Vec::new();
    let mut depth = 0usize;
    let mut pattern_start = 0;
    let mut opened = None;
    for (at, c) in code.char_indices() {
        match c {
            '{' => {
                if depth == 0 {
                    let begin = code[pattern_start..at].trim() == "BEGIN";
                    opened = begin.then_some(at);
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(start) = opened.take() {
                        rules.push(start..at);
                    }
                    pattern_start = at + 1;
                }
            }
            ';' | '\n' if depth == 0 => pattern_start = at + 1,
            _ => {}
        }
    }
    rules
}

/// `sed` as its words read.
struct Sed<'a> {
    in_place: bool,
    quiet: bool,
    extended: bool,
    scripts: Vec<String>,
    /// A script from a file, or an option not read here.
    unread: bool,
    files: Vec<&'a Word>,
}

impl<'a> Sed<'a> {
    fn read(words: &'a [Word]) -> Self {
        let mut sed = Sed {
            in_place: false,
            quiet: false,
            extended: false,
            scripts: Vec::new(),
            unread: false,
            files: Vec::new(),
        };
        let mut operands: Vec<&Word> = Vec::new();
        let mut at = 0;
        let mut options = true;
        while let Some(word) = words.get(at) {
            at += 1;
            let text = word.text.as_str();
            if !options || text == "-" || !text.starts_with('-') {
                operands.push(word);
                continue;
            }
            if text == "--" {
                options = false;
                continue;
            }
            if let Some(long) = text.strip_prefix("--") {
                let (name, glued) = long.split_once('=').map_or((long, None), |(name, value)| {
                    (name, Some(value.to_string()))
                });
                match name {
                    "in-place" => sed.in_place = true,
                    "quiet" | "silent" => sed.quiet = true,
                    "regexp-extended" => sed.extended = true,
                    // `--debug` prints each line it reads, the values too:
                    // not read as harmless (falls to `unread`).
                    "separate" | "null-data" | "unbuffered" | "posix" | "sandbox"
                    | "follow-symlinks" => {}
                    "line-length" => {
                        if glued.is_none() {
                            at += 1;
                        }
                    }
                    "expression" => {
                        let script = glued.or_else(|| {
                            at += 1;
                            words.get(at - 1).map(|word| word.text.clone())
                        });
                        match script {
                            Some(script) => sed.scripts.push(script),
                            None => sed.unread = true,
                        }
                    }
                    _ => sed.unread = true,
                }
                continue;
            }
            let flags = &text[1..];
            for (index, letter) in flags.char_indices() {
                let rest = &flags[index + letter.len_utf8()..];
                match letter {
                    'n' => sed.quiet = true,
                    'E' | 'r' => sed.extended = true,
                    's' | 'z' | 'u' => {}
                    // The rest of the word is the suffix of a backup.
                    'i' => {
                        sed.in_place = true;
                        break;
                    }
                    'e' | 'f' | 'l' => {
                        let value = if rest.is_empty() {
                            at += 1;
                            words.get(at - 1).map(|word| word.text.clone())
                        } else {
                            Some(rest.to_string())
                        };
                        match (letter, value) {
                            ('e', Some(script)) => sed.scripts.push(script),
                            ('l', Some(_)) => {}
                            _ => sed.unread = true,
                        }
                        break;
                    }
                    _ => {
                        sed.unread = true;
                        break;
                    }
                }
            }
        }
        if sed.scripts.is_empty() && !sed.unread && !operands.is_empty() {
            sed.scripts.push(operands.remove(0).text.clone());
        }
        sed.files = operands;
        sed
    }

    /// Whether nothing a secrets file holds comes out on its output: it
    /// edits the file in place and its script prints, writes and runs
    /// nothing; or it prints no line; or, where `env_lines` (what it reads
    /// is the lines of a file of `KEY=VALUE` lines, each whole), every line
    /// it prints has lost what follows its first `=` (`sed 's/=.*//'`, `sed
    /// 's/=.*/=***/'`; not `s/=.*//2`), or is deleted. In any other file a
    /// line may hold its secret with no `=` before it, or none at all, and
    /// a mask leaves it whole.
    fn hides_values(&self, env_lines: bool) -> bool {
        if self.unread || self.scripts.is_empty() {
            return false;
        }
        let mut commands = Vec::new();
        for script in &self.scripts {
            match sed_commands(script) {
                Some(found) => commands.extend(found),
                None => return false,
            }
        }
        if commands.iter().any(|command| command.writes_or_runs) {
            return false;
        }
        if self.in_place {
            return true;
        }
        let mut masks_every_line = false;
        for command in &commands {
            match &command.kind {
                SedKind::Delete => {}
                SedKind::Substitute {
                    pattern,
                    replacement,
                    prints,
                    first,
                } => {
                    let masks =
                        env_lines && *first && masks_the_value(pattern, replacement, self.extended);
                    if *prints && !masks {
                        return false;
                    }
                    if masks && !command.addressed {
                        masks_every_line = true;
                    }
                }
                SedKind::Other => return false,
            }
        }
        self.quiet || masks_every_line
    }
}

/// One command of a `sed` script, as far as it matters here.
struct SedCommand {
    /// It applies to the lines an address picks, not to every line.
    addressed: bool,
    /// It writes a file or runs a command (`w`, `e`, the `w` and `e` flags).
    writes_or_runs: bool,
    kind: SedKind,
}

enum SedKind {
    Delete,
    Substitute {
        pattern: String,
        replacement: String,
        /// The `p` flag.
        prints: bool,
        /// It replaces from the first match of each line: no number flag,
        /// or `1`. With `2` or more (`s/=.*//2`) a pattern that runs to the
        /// end of the line never matches again, and the line goes out as
        /// it is.
        first: bool,
    },
    /// Anything else: it may print (`p`, `n`, `l`, `=`), keep a line for
    /// later (`h`, `x`), or add text.
    Other,
}

/// The commands of a `sed` script, or `None` where it does not read.
fn sed_commands(script: &str) -> Option<Vec<SedCommand>> {
    let chars: Vec<char> = script.chars().collect();
    let mut at = 0;
    let mut commands = Vec::new();
    // Text up to an unescaped `end`, with its escapes kept.
    let until = |at: &mut usize, end: char| -> Option<String> {
        let mut text = String::new();
        while let Some(&c) = chars.get(*at) {
            *at += 1;
            if c == '\\' {
                text.push(c);
                text.push(*chars.get(*at)?);
                *at += 1;
                continue;
            }
            if c == end {
                return Some(text);
            }
            if c == '\n' {
                return None;
            }
            text.push(c);
        }
        None
    };
    // An address: a line number, `$`, `/regex/` or `\cregexc`, with its
    // flags; `false` where none stands.
    let address = |at: &mut usize| -> Option<bool> {
        match chars.get(*at) {
            Some(c) if c.is_ascii_digit() => {
                while chars
                    .get(*at)
                    .is_some_and(|c| c.is_ascii_digit() || *c == '~')
                {
                    *at += 1;
                }
                Some(true)
            }
            Some('$') => {
                *at += 1;
                Some(true)
            }
            Some('/') => {
                *at += 1;
                until(at, '/')?;
                while chars.get(*at).is_some_and(|c| matches!(c, 'I' | 'M')) {
                    *at += 1;
                }
                Some(true)
            }
            Some('\\') => {
                let end = *chars.get(*at + 1)?;
                *at += 2;
                until(at, end)?;
                while chars.get(*at).is_some_and(|c| matches!(c, 'I' | 'M')) {
                    *at += 1;
                }
                Some(true)
            }
            _ => Some(false),
        }
    };
    loop {
        while chars
            .get(at)
            .is_some_and(|c| c.is_whitespace() || *c == ';')
        {
            at += 1;
        }
        let Some(&first) = chars.get(at) else {
            break;
        };
        if first == '#' {
            while chars.get(at).is_some_and(|c| *c != '\n') {
                at += 1;
            }
            continue;
        }
        let mut addressed = address(&mut at)?;
        if addressed && chars.get(at) == Some(&',') {
            at += 1;
            if matches!(chars.get(at), Some('+' | '~')) {
                at += 1;
            }
            address(&mut at)?;
        }
        while chars
            .get(at)
            .is_some_and(|c| c.is_whitespace() || *c == '!')
        {
            if chars[at] == '!' {
                addressed = true;
            }
            at += 1;
        }
        let command = *chars.get(at)?;
        at += 1;
        match command {
            'd' | 'D' => commands.push(SedCommand {
                addressed,
                writes_or_runs: false,
                kind: SedKind::Delete,
            }),
            's' => {
                let delimiter = *chars.get(at)?;
                if delimiter == '\\' || delimiter == '\n' {
                    return None;
                }
                at += 1;
                let pattern = until(&mut at, delimiter)?;
                let replacement = until(&mut at, delimiter)?;
                let mut prints = false;
                let mut writes_or_runs = false;
                let mut number: Option<u64> = None;
                while let Some(&flag) = chars.get(at) {
                    match flag {
                        'p' => prints = true,
                        'w' | 'W' | 'e' => {
                            writes_or_runs = true;
                            break;
                        }
                        'g' | 'i' | 'I' | 'm' | 'M' => {}
                        c if c.is_ascii_digit() => {
                            // Two numbers is no command sed runs.
                            if number.is_some() {
                                return None;
                            }
                            let mut value = 0u64;
                            while let Some(digit) = chars.get(at).and_then(|c| c.to_digit(10)) {
                                value = value.saturating_mul(10).saturating_add(u64::from(digit));
                                at += 1;
                            }
                            number = Some(value);
                            continue;
                        }
                        _ => break,
                    }
                    at += 1;
                }
                let first = number.is_none_or(|number| number == 1);
                if writes_or_runs {
                    return Some(vec![SedCommand {
                        addressed,
                        writes_or_runs,
                        kind: SedKind::Other,
                    }]);
                }
                commands.push(SedCommand {
                    addressed,
                    writes_or_runs,
                    kind: SedKind::Substitute {
                        pattern,
                        replacement,
                        prints,
                        first,
                    },
                });
            }
            'w' | 'W' | 'e' | 'r' | 'R' => {
                return Some(vec![SedCommand {
                    addressed,
                    writes_or_runs: true,
                    kind: SedKind::Other,
                }])
            }
            _ => {
                commands.push(SedCommand {
                    addressed,
                    writes_or_runs: false,
                    kind: SedKind::Other,
                });
                return Some(commands);
            }
        }
    }
    Some(commands)
}

/// Whether `s/pattern/replacement/` takes off what follows the first `=` of
/// every line that has one, and puts none of it back: the pattern runs from
/// the start of the key's name (any name, never one picked) to the end of
/// the line, and the replacement holds no `&` and no group but one that
/// stops before the `=`.
fn masks_the_value(pattern: &str, replacement: &str, extended: bool) -> bool {
    let Some(head) = pattern
        .strip_suffix("=.*$")
        .or_else(|| pattern.strip_suffix("=.*"))
    else {
        return false;
    };
    let head = head.strip_prefix('^').unwrap_or(head);
    let group = if extended { "([^=]*)" } else { "\\([^=]*\\)" };
    let grouped = head == group;
    if !(head.is_empty() || head == "[^=]*" || grouped) {
        return false;
    }
    let mut chars = replacement.chars();
    while let Some(c) = chars.next() {
        match c {
            '&' => return false,
            '\\' => match chars.next() {
                Some('1') if grouped => {}
                Some(digit) if digit.is_ascii_digit() => return false,
                _ => {}
            },
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mask_runs_from_any_name_to_the_end_of_the_line() {
        for (pattern, replacement, extended) in [
            ("=.*", "", false),
            ("=.*$", "=***", false),
            ("^[^=]*=.*", "", false),
            ("^\\([^=]*\\)=.*", "\\1", false),
            ("^([^=]*)=.*", "\\1=<hidden>", true),
        ] {
            assert!(
                masks_the_value(pattern, replacement, extended),
                "{pattern} {replacement}"
            );
        }
        for (pattern, replacement, extended) in [
            // One key picked: every other line goes out as it is.
            ("^DEBUG=.*", "DEBUG=0", false),
            ("=.*", "&", false),
            ("=\\(.*\\)", "\\1", false),
            ("^\\([^=]*\\)=.*", "\\2", false),
            // Literal parentheses in a basic expression pick a few lines.
            ("^([^=]*)=.*", "\\1", false),
            ("=", "", false),
        ] {
            assert!(
                !masks_the_value(pattern, replacement, extended),
                "{pattern} {replacement}"
            );
        }
    }

    #[test]
    fn a_sed_script_is_read_command_by_command() {
        let read = |script: &str| sed_commands(script).map(|found| found.len());
        assert_eq!(read("s/=.*//"), Some(1));
        assert_eq!(read("/^#/d; s/=.*//"), Some(2));
        assert_eq!(read("1d\ns|=.*||g"), Some(2));
        assert_eq!(read("s/=.*"), None);
        let first =
            |script: &str| sed_commands(script).and_then(|mut found| found.drain(..).next());
        assert!(first("/API/s/=.*//").is_some_and(|command| command.addressed));
        assert!(first("$!s/=.*//").is_some_and(|command| command.addressed));
        assert!(first("s/=.*//w /dev/stdout").is_some_and(|command| command.writes_or_runs));
        assert!(first("p").is_some_and(|command| matches!(command.kind, SedKind::Other)));
    }

    #[test]
    fn an_awk_program_names_only_when_every_rule_prints_the_first_field() {
        let names = |program: &str| {
            let words: Vec<Word> = ["-F=", program, "/srv/app/.env"]
                .iter()
                .map(|text| Word {
                    text: text.to_string(),
                    ..Word::default()
                })
                .collect();
            Awk::read(&words).names_only()
        };
        assert!(names("{print $1}"));
        assert!(names("/^[A-Z]/{print $1}"));
        assert!(names("NR>1 { print $1 } END { print NR }"));
        assert!(names("{printf \"%s\\n\", $1}"));
        assert!(!names("{print $2}"));
        assert!(!names("{print}"));
        assert!(!names("{print $0}"));
        assert!(!names("{print $NF}"));
        assert!(!names("{print $10}"));
        assert!(!names("/API/"));
        assert!(!names("/API/;{print $1}"));
        assert!(!names("{system(\"cat \" FILENAME)}"));
        assert!(!names("{getline line; print $1 line}"));
    }

    #[test]
    fn a_substitution_numbered_past_the_first_match_masks_nothing() {
        let kind = |script: &str| {
            sed_commands(script)
                .and_then(|mut found| found.drain(..).next())
                .map(|command| command.kind)
        };
        let first = |script: &str| match kind(script) {
            Some(SedKind::Substitute { first, .. }) => Some(first),
            _ => None,
        };
        assert_eq!(first("s/=.*//"), Some(true));
        assert_eq!(first("s/=.*//g"), Some(true));
        assert_eq!(first("s/=.*//1"), Some(true));
        assert_eq!(first("s/=.*//1g"), Some(true));
        assert_eq!(first("s/=.*//2"), Some(false));
        assert_eq!(first("s/=.*//3g"), Some(false));
        assert_eq!(first("s/=.*//g12p"), Some(false));
        assert_eq!(first("s/=.*//0"), Some(false));
        assert!(sed_commands("s/=.*//2g3").is_none());
    }

    #[test]
    fn a_first_field_names_only_where_every_line_splits_at_equals() {
        let names = |words: &[&str]| {
            let words: Vec<Word> = words
                .iter()
                .map(|text| Word {
                    text: text.to_string(),
                    ..Word::default()
                })
                .collect();
            Awk::read(&words).names_only()
        };
        assert!(names(&["-F=", "{print $1}", "/srv/app/.env"]));
        assert!(names(&["BEGIN { FS = \"=\" } {print $1}", "/srv/app/.env"]));
        assert!(names(&["{print $1}", "FS==", "/srv/app/.env"]));
        assert!(names(&["-v", "FS==", "{print $1}"]));
        assert!(!names(&[
            "-F=",
            "-v",
            "RS==",
            "{print $1}",
            "/srv/app/.env"
        ]));
        assert!(!names(&["-F=", "-vRS==", "{print $1}", "/srv/app/.env"]));
        assert!(!names(&[
            "-F=",
            "BEGIN{RS=\"=\"} {print $1}",
            "/srv/app/.env"
        ]));
        assert!(!names(&["-F=", "{print $1}", "RS==", "/srv/app/.env"]));
        assert!(!names(&[
            "-F=",
            "{gsub(/=/,\"\"); print $1}",
            "/srv/app/.env"
        ]));
        assert!(!names(&["-F=", "{gensub(/=/,\"\",\"g\")} {print $1}"]));
        assert!(!names(&["-F=", "{NF=1; print $1}", "/srv/app/.env"]));
        assert!(!names(&["{print $1}", "/srv/app/.env", "FS=="]));
        assert!(!names(&[
            "-F=",
            "NR==1{FS=\":\"} {print $1}",
            "/srv/app/.env"
        ]));
        assert!(!names(&["-F:", "{FS=\"=\"} {print $1}", "/srv/app/.env"]));
        assert!(!names(&[
            "-F=",
            "BEGIN{FS=\":\"} {print $1}",
            "/srv/app/.env"
        ]));
        assert!(!names(&[
            "-F=",
            "@include \"x\"; {print $1}",
            "/srv/app/.env"
        ]));
        assert!(!names(&[
            "-F=",
            "-v",
            "FPAT=.*",
            "{print $1}",
            "/srv/app/.env"
        ]));
    }

    #[test]
    fn a_pattern_names_a_secret_it_could_match() {
        let word = |text: &str| {
            crate::shell_words::read_line(&format!("cat {text}")).commands[0].words[1].clone()
        };
        assert_eq!(
            word_secret(&word("/srv/app/.en?")).as_deref(),
            Some("/srv/app/.env")
        );
        assert!(word_secret(&word("/srv/app/.e[n]v")).is_some());
        assert!(word_secret(&word("~/.ssh/id_*")).is_some());
        assert!(word_secret(&word("/etc/ssl/private/server.ke?")).is_some());
        assert!(word_secret(&word("/srv/app/*.md")).is_none());
        assert!(word_secret(&word("/srv/app/*")).is_none());
        assert!(word_secret(&word("/srv/app/?env")).is_none());
        assert!(word_secret(&word("'/srv/app/.en?'")).is_none());
        assert_eq!(glob_secret(".en?").as_deref(), Some(".env"));
        assert!(glob_secret("*.md").is_none());
    }

    #[test]
    fn an_ssh_command_hands_over_its_words_after_the_host() {
        let remote = |line: &str| ssh_lines_as_written(line);
        assert_eq!(
            remote("ssh -p 22 h cat /srv/app/.env"),
            ["cat /srv/app/.env"]
        );
        assert_eq!(remote("ssh h -t 'cat .env'"), ["cat .env"]);
        assert_eq!(
            remote("ssh h \"cat .env; echo $USER\""),
            ["cat .env; echo $USER"]
        );
        assert_eq!(remote("s''sh h 'cat .env'"), ["cat .env"]);
        assert_eq!(remote("ssh -oRemoteCommand='cat .env' h"), ["cat .env"]);
        assert_eq!(remote("ssh -o 'RemoteCommand cat .env' h"), ["cat .env"]);
        assert_eq!(remote("ssh h <<'EOF'\ncat .env\nEOF"), ["cat .env\n"]);
        assert_eq!(remote("printf '%s' 'cat .env' | ssh h"), ["%s", "cat .env"]);
        assert!(remote("ssh h 'cat > x' <<'EOF'\ncat .env\nEOF") == ["cat > x"]);
        assert!(remote("ssh -Z h 'cat .env'").is_empty());
        assert!(remote("cat .env").is_empty());
    }

    fn words(texts: &[&str]) -> Vec<Word> {
        texts
            .iter()
            .map(|text| Word {
                text: text.to_string(),
                ..Word::default()
            })
            .collect()
    }

    #[test]
    fn each_search_reads_its_own_options() {
        let read = |program: &str, texts: &[&str]| {
            let words = words(texts);
            let search = Search::read(program, &words);
            (
                search.quiet,
                search.lists,
                search
                    .files
                    .iter()
                    .map(|word| word.text.clone())
                    .collect::<Vec<_>>(),
            )
        };
        let env = || vec!["/srv/app/.env".to_string()];
        // ripgrep's `-L` follows links; grep's lists file names.
        assert_eq!(
            read("rg", &["-L", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        assert_eq!(
            read("rg", &["-uL", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        assert_eq!(
            read("grep", &["-L", "PW", "/srv/app/.env"]),
            (true, true, env())
        );
        // ag and ack recurse with `-r`; ag's `-t` and `-f` take no value.
        assert_eq!(
            read("ag", &["-r", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        assert_eq!(
            read("ag", &["-t", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        assert_eq!(
            read("ag", &["-f", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        assert_eq!(
            read("ack", &["-r", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        assert_eq!(
            read("ag", &["--silent", "PW", "/srv/app/.env"]),
            (false, false, env())
        );
        // A letter whose value is optional takes none here: the file
        // stays a file.
        assert!(read("ack", &["-C", "PW", "/srv/app/.env"])
            .2
            .contains(&env()[0]));
        // Names printed: `ag -g` takes the pattern as its value, `ack -f`
        // takes none, `ack -g` reads its pattern as a name.
        assert_eq!(
            read("ag", &["-g", "x", "/srv"]),
            (true, true, vec!["/srv".to_string()])
        );
        assert_eq!(read("ack", &["-f", "/srv/app/.env"]), (true, true, env()));
        let words = words(&["-g", "\\.env$", "/srv"]);
        assert_eq!(Search::read("ack", &words).included, ["\\.env$"]);
        assert_eq!(
            read("rg", &["--files", "/srv"]),
            (true, true, vec!["/srv".to_string()])
        );
    }

    #[test]
    fn only_a_file_of_keys_has_the_shape_of_one() {
        assert_eq!(secret_shape("/srv/app/.env"), Some(true));
        assert_eq!(secret_shape("/srv/app/.env.local"), Some(true));
        assert_eq!(secret_shape("/srv/app/prod.env"), Some(true));
        assert_eq!(secret_shape("--env-file=/srv/app/.env"), Some(true));
        assert_eq!(secret_shape("/srv/app/.en?"), Some(true));
        assert_eq!(secret_shape("/srv/app/.env.key"), Some(false));
        assert_eq!(secret_shape("/srv/app/.env*"), Some(false));
        assert_eq!(secret_shape("/srv/app/.e{nv,nv.key}"), Some(false));
        assert_eq!(secret_shape("~/.ssh/.env"), Some(false));
        assert_eq!(secret_shape("~/.ssh/id_ed25519"), Some(false));
        assert_eq!(secret_shape("~/.pgpass"), Some(false));
        assert_eq!(secret_shape("~/.docker/config.json"), Some(false));
        assert_eq!(secret_shape("/srv/app/README.md"), None);
        assert_eq!(secret_shape("/srv/app/.env.example"), None);
        // A pattern that could match a `.env` and a key is taken as a key.
        assert_eq!(
            glob_secret("/srv/app/.*e*").map(|found| secret_shape(&found)),
            Some(Some(false))
        );
    }

    #[test]
    fn a_line_is_kept_whole_only_by_programs_that_pass_it_on() {
        let keeps = |program: &str, texts: &[&str]| keeps_lines_whole(program, &words(texts));
        assert!(keeps("cat", &[]));
        assert!(keeps("sort", &["-t=", "-k2"]));
        assert!(keeps("head", &["-n", "5"]));
        assert!(keeps("tail", &["-n", "+2"]));
        assert!(keeps("grep", &["-v", "^#"]));
        assert!(keeps("grep", &["-e", "o"]));
        assert!(!keeps("head", &["-c", "50"]));
        assert!(!keeps("head", &["-qc50"]));
        assert!(!keeps("tail", &["--bytes=9"]));
        assert!(!keeps("grep", &["-o", "[^=]*$"]));
        assert!(!keeps("grep", &["-io", "x"]));
        assert!(!keeps("base64", &[]));
        assert!(!keeps("fold", &["-w", "8"]));
        assert!(!keeps("rev", &[]));
    }

    #[test]
    fn a_substitution_is_kept_where_a_command_sets_it_as_variables() {
        let kept = |line: &str| {
            kept_substitutions(&read_line(line))
                .into_iter()
                .map(|(text, uses)| {
                    let use_ = &uses[0];
                    (text, use_.captured.clone(), use_.program)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            kept("X=$(cat .env); ./deploy.sh"),
            [("cat .env".to_string(), Some("X".to_string()), None)]
        );
        assert_eq!(
            kept("export $(grep -v '^#' .env | xargs) && ./deploy.sh"),
            [("grep -v '^#' .env | xargs".to_string(), None, None)]
        );
        assert_eq!(
            kept("env -i $(cat .env | xargs) ./deploy.sh"),
            [("cat .env | xargs".to_string(), None, Some(3))]
        );
        assert!(kept("env -S \"$(cat .env)\" x").is_empty());
        assert!(kept("echo $(cat .env)").is_empty());
        // Also printed where it stands a second time.
        assert!(kept("X=$(cat .env); echo \"$(cat .env)\"").is_empty());
        assert!(prints_env_lines("grep -v '^#' /srv/app/.env | xargs"));
        assert!(prints_env_lines("xargs < /srv/app/.env"));
        assert!(!prints_env_lines("cat ~/.pgpass"));
        assert!(!prints_env_lines("base64 /srv/app/.env"));
        assert!(!prints_env_lines("cat /srv/app/.env; echo x"));
    }

    #[test]
    fn sshpass_runs_the_program_after_its_options() {
        let texts = |line: &str| -> Vec<String> {
            read_line(line).commands[0]
                .words
                .iter()
                .map(|word| word.text.clone())
                .collect()
        };
        assert_eq!(
            program_index(&texts("sshpass -p x ssh h cat .env")),
            Some(3)
        );
        assert_eq!(program_index(&texts("sshpass -px ssh h")), Some(2));
        assert_eq!(program_index(&texts("sshpass -e -v ssh h")), Some(3));
        assert_eq!(program_index(&texts("sshpass -f /tmp/pw scp a b")), Some(3));
        assert_eq!(program_index(&texts("ssh h")), Some(0));
    }

    #[test]
    fn a_word_names_another_host_as_a_copier_writes_one() {
        assert!(names_another_host("h:/srv/app/.env"));
        assert!(names_another_host("deploy@app.example.net:.env"));
        assert!(names_another_host("rsync://h/app/.env"));
        assert!(!names_another_host("/srv/app/.env"));
        assert!(!names_another_host("./a:b"));
        assert!(!names_another_host("-e"));
    }
}
