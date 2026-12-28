//! A git whose editor is a shell or an interpreter runs the message.
//!
//! Git opens the message file in the editor it is given: `core.editor` or
//! `sequence.editor` set with `-c` or by an earlier `git config` on the
//! line, or `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `VISUAL` or `EDITOR` set
//! for it. When that editor is a shell (`sh`, `bash -x`, `env zsh`), the
//! file is its script: the text of `-m`, and the body of a here-document or
//! a here-string git reads with `-F -`, run as shell lines. When it is an
//! interpreter (`python3`, `perl`), they run as that language's code. An
//! alias that starts with `!` runs its value through a shell with the words
//! after it appended. Measured 2026-11-25 on main 542cc8c: `git -c
//! core.editor=sh commit -e -m 'rm -rf ~'`, `GIT_EDITOR=sh git commit -F -`
//! with a here-document and `git -c alias.x='!sh -c' x 'rm -rf ~'` were all
//! allowed. An ordinary editor (`vim`, `nano`, `code --wait`, `true`)
//! runs nothing of the message, and its message is not read.
//!
//! The editor and the aliases are read wherever the line gives git a
//! setting: `-c`, `--config-env=<key>=<variable>`, the
//! `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` pairs,
//! `GIT_CONFIG_PARAMETERS`, and an earlier `git config [scope] <key>
//! <value>`. The line an alias runs is read in the
//! place of the git command, so what the line feeds git on its input (a
//! pipe, a here-document, a here-string) is what the alias's shell reads as
//! its script. Measured 2026-12-04 on main e2f5d53: `git -c alias.x='!sh'
//! x <<< 'rm -rf ~'`, `echo 'rm -rf ~' | git -c alias.x='!bash' x`, `git
//! config alias.x '!sh -c'; git x 'rm -rf ~'` and the same alias given by
//! `GIT_CONFIG_KEY_0`/`GIT_CONFIG_VALUE_0` were all allowed.
//!
//! The file an editor is handed holds what the line does not show: the
//! todo list of an interactive rebase (`GIT_SEQUENCE_EDITOR=sh git rebase
//! -i` runs it as a script, and its lines hold the subjects earlier commits
//! wrote), an old message (`--amend`, `revert`), and what git adds to a
//! message given with `-m` (the staged diff under `commit.verbose`). Every
//! editor the line gives git is read here ([`editors_given`]) and judged
//! with the settings git runs (`crate::threats::check_git_config_runs_program`),
//! which refuses there a shell or an interpreter with no code and no script
//! of its own, whatever git command follows (allowed by guard-v1.6.20).

use super::{
    collect_nodes_of_kind, command_words, effective_command_words, heredoc_owner,
    interpreter_language, is_code_language, is_shell_name, node_is_in_literal_unreachable_branch,
    node_text, normalized_command_name, shell_literal_word, stdin_code_text, Assignment,
};

/// The variables git takes its editor from.
const EDITOR_VARIABLES: &[&str] = &["GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "VISUAL", "EDITOR"];

/// The settings git takes its editor from.
const EDITOR_SETTINGS: &[&str] = &["core.editor", "sequence.editor"];

/// The subcommands that write a message file and may open it in the editor.
const MESSAGE_SUBCOMMANDS: &[&str] = &["commit", "tag", "merge", "notes"];

/// Git's own options before the subcommand that take the next word.
const GIT_OPTIONS_WITH_VALUE: &[&str] = &[
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--exec-path",
    "--config-env",
    "--super-prefix",
    "--list-cmds",
    "--attr-source",
];

/// What an editor does with the file it is handed.
#[derive(Debug, PartialEq)]
enum Runs {
    /// A shell runs it as its script.
    Shell,
    /// An interpreter, named as written, runs it as code.
    Code(String),
}

/// A git command of a line, with what the line gives it.
struct GitCall<'tree> {
    command: tree_sitter::Node<'tree>,
    git: Git,
    /// Every setting the line gives it, in the order git reads them: an
    /// earlier `git config`, the environment's pairs, then its own `-c` and
    /// `--config-env`.
    settings: Vec<(String, String)>,
    /// The variables it sees.
    environment: Vec<(String, String)>,
}

/// The git commands of a line, each with the settings and the variables
/// the line gives it.
fn git_calls<'tree>(
    bytes: &[u8],
    commands: &[tree_sitter::Node<'tree>],
    assignments: &[Assignment],
) -> Vec<GitCall<'tree>> {
    let mut calls = Vec::new();
    let mut set_by_config: Vec<(usize, String, String)> = Vec::new();
    let setters = std::str::from_utf8(bytes)
        .ok()
        .map(|line| LineSetters::read(line, assignments));
    // What the line may set by other ways is asked of the whole line, so the
    // answer is the same for each of its gits: asked once, at the first.
    let set_otherwise: std::cell::OnceCell<Vec<(&str, String)>> = std::cell::OnceCell::new();
    for command in commands {
        if node_is_in_literal_unreachable_branch(*command, bytes) {
            continue;
        }
        let Some(words) = command_words(*command, bytes) else {
            continue;
        };
        let Some(effective) = effective_command_words(&words, 0) else {
            continue;
        };
        if normalized_command_name(&effective[0]) != "git" {
            continue;
        }
        let at_command = command.start_byte();
        let git = read_git(&effective[1..]);
        // `git config core.editor sh` and `git config alias.x '!sh'` set
        // the editor and the alias of the gits after it.
        if git.subcommand.as_deref() == Some("config") {
            if let Some((key, value)) = config_setting(&git.rest) {
                set_by_config.push((command.end_byte(), key, value));
            }
        }
        // The variables the git sees: `GIT_EDITOR=sh git`, `env
        // GIT_EDITOR=sh git`, and any value set before it (`export
        // GIT_EDITOR=sh; git ...`).
        let mut environment: Vec<(String, String)> = Vec::new();
        for (name, value, at, _, _) in assignments {
            if *at <= at_command {
                if let Some(value) = value {
                    environment.push((name.clone(), shell_literal_word(value)));
                }
            }
        }
        // A variable the line gives a value its text does not show as an
        // assignment (`read GIT_EDITOR`, `printf -v EDITOR`, `for VISUAL
        // in`, a name `eval` or a reference builds): git sees an editor the
        // line does not name.
        if let Some(setters) = &setters {
            for (name, value) in set_otherwise.get_or_init(|| {
                EDITOR_VARIABLES
                    .iter()
                    .filter_map(|name| Some((*name, setters.value_set_otherwise(name)?)))
                    .collect()
            }) {
                environment.push(((*name).to_string(), value.clone()));
            }
        }
        let mut cursor = command.walk();
        let prefix = command
            .children(&mut cursor)
            .filter(|child| child.kind() == "variable_assignment")
            .map(|child| node_text(child, bytes));
        let wrapper = words[..words.len() - effective.len()].iter().cloned();
        for assignment in prefix.chain(wrapper) {
            if let Some((name, value)) = assignment.split_once('=') {
                let value = resolved_from(&environment, shell_literal_word(value), &setters);
                environment.push((name.to_owned(), value));
            }
        }
        let mut settings: Vec<(String, String)> = set_by_config
            .iter()
            .filter(|(at, _, _)| *at <= at_command)
            .map(|(_, key, value)| (key.clone(), value.clone()))
            .collect();
        settings.extend(environment_settings(&environment));
        // A variable the line does not set holds what the agent's own
        // environment does (`--config-env=core.editor=SHELL`): its value is
        // the expansion, which the line does not name.
        for (key, variable) in &git.config_env {
            let set_plainly = setters
                .as_ref()
                .is_some_and(|setters| setters.set_once_plainly(variable));
            match environment
                .iter()
                .rev()
                .find(|(name, _)| name == variable)
                .filter(|_| set_plainly)
            {
                Some((_, value)) => settings.push((key.clone(), value.clone())),
                None => settings.push((key.clone(), format!("${variable}"))),
            }
        }
        settings.extend(git.settings.iter().cloned());
        calls.push(GitCall {
            command: *command,
            git,
            settings,
            environment,
        });
    }
    calls
}

/// PURE. `value` with a variable the line set before it put in its place,
/// where it is that variable alone (`$E`, `${E}`) and the line sets it once,
/// by a plain assignment ([`LineSetters::set_once_plainly`]): `E=vim;
/// GIT_EDITOR=$E` gives git `vim`. Any other value stays as written, an
/// expansion the line does not set, or sets where the words do not show in
/// what order or to what (`E=vim; read E <<< sh`, `f() { E=sh; }; E=vim;
/// f`), included: read as a program the line does not name.
fn resolved_from(
    environment: &[(String, String)],
    value: String,
    setters: &Option<LineSetters>,
) -> String {
    let name = value
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
        .or_else(|| value.strip_prefix('$'))
        .filter(|name| {
            setters
                .as_ref()
                .is_some_and(|setters| setters.set_once_plainly(name))
        });
    match name.and_then(|name| environment.iter().rev().find(|(set, _)| set == name)) {
        Some((_, set)) => set.clone(),
        None => value,
    }
}

/// How a line may set its variables. An assignment the grammar shows
/// (`E=vim`, `export E=vim`, `GIT_EDITOR=vim git`) is one way, counted from
/// the parse; every other word that may give a name a value is another: the
/// name as a word of its own (`read E`, `for E in`, `mapfile E`, `printf -v
/// E`, glued `printf -vE`) or a default that assigns (`${E:=x}`). A name only
/// exported, made read-only or unset (`unset E`, `env -u E`) keeps the
/// value it had or loses it. `eval`,
/// `source` and `.` as a command, a `trap` (its code runs before each
/// command), and a name reference (`declare -n`), set
/// names the grammar does not show: then a word that names the variable
/// beside `=` and is no assignment of the parse sets it too, as does one a
/// declaration builtin is handed quoted or escaped (`declare "E=sh"`,
/// `export 'E=sh'`, `declare E\=sh`). A setter handed its name by an
/// expansion (`read $X`, `printf -v "$X"`, `declare $X=sh`) may set each
/// name whose missing part the text holds ([`may_be_the_name`]).
///
/// Read on the line as the checks read it and, where an analysis holds the
/// line as written and it differs, on that line too: the resolver blanks the
/// words it reads as data, and a setter it blanks (`printf -v"E" sh`) still
/// sets. A name is set otherwise where either reading says so, and set once
/// plainly only where both do.
struct LineSetters {
    readings: Vec<SetterReading>,
}

impl LineSetters {
    fn read(line: &str, assignments: &[Assignment]) -> Self {
        let mut readings = vec![SetterReading::read(line, assignments)];
        if let Some(written) = super::flow::held_line().filter(|written| written != line) {
            if let Some((tree, _)) = super::parse_line(&written) {
                let assignments = super::literal_assignments(tree.root_node(), written.as_bytes());
                readings.push(SetterReading::read(&written, &assignments));
            }
        }
        Self { readings }
    }

    /// Whether something other than an assignment of the parse may give
    /// `name` a value, on either reading.
    fn set_otherwise(&self, name: &str) -> bool {
        self.readings
            .iter()
            .any(|reading| reading.set_otherwise(name))
    }

    /// The value `name` holds where something other than an assignment of the
    /// parse may give it one: an expansion, which names no program. Where
    /// only a name put together or decoded may be that one, and no word of
    /// the text, of the line that runs it or of a file they read is the
    /// name, the value says so ([`BUILT_NAME_ALONE`]).
    fn value_set_otherwise(&self, name: &str) -> Option<String> {
        if self
            .readings
            .iter()
            .any(|reading| reading.set_by_its_name(name) || reading.held.says(name))
        {
            Some(format!("${name}"))
        } else {
            self.set_otherwise(name)
                .then(|| format!("${name}{BUILT_NAME_ALONE}"))
        }
    }

    /// Whether the line sets `name` in one place, by an assignment of the
    /// parse, and builds no names, on every reading: only then does the
    /// value its words show stand for the variable at a later word.
    fn set_once_plainly(&self, name: &str) -> bool {
        self.readings
            .iter()
            .all(|reading| reading.set_once_plainly(name))
    }
}

/// What follows the value of a variable only a name the text builds may set.
const BUILT_NAME_ALONE: &str = ", if a name the text builds is this one";

/// Whether `said`, a finding of the program a setting of git names, is of a
/// variable no word the guard read is the name of.
pub(crate) fn editor_only_a_built_name_sets(said: &str) -> bool {
    EDITOR_VARIABLES.iter().any(|name| {
        said.starts_with(&format!(
            "sets git's `{name}` to `${name}{BUILT_NAME_ALONE}`"
        ))
    })
}

/// The builtins that give the names they are handed a value: a name handed
/// to one of them by an expansion may be any name.
const NAME_SETTERS: &[&str] = &[
    "read",
    "mapfile",
    "readarray",
    "printf",
    "getopts",
    "declare",
    "typeset",
    "local",
    "export",
    "readonly",
];

/// Whether a name a setter is handed is built by an expansion or a
/// substitution, so the text does not show which name it sets.
fn built_name(name: &str) -> bool {
    name.contains(['$', '`'])
}

/// Whether `word` is a redirection, and whether its target is the next word
/// (an operator alone) rather than glued to it.
fn redirection(word: &str) -> Option<bool> {
    let operator = word.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
    if !operator.starts_with(['<', '>']) {
        return None;
    }
    let target = operator.trim_start_matches(['<', '>', '&', '|']);
    Some(target.is_empty())
}

/// A part of a name a setter is handed ([`may_be_the_name`]).
#[derive(Debug, PartialEq)]
enum NamePart {
    Text(String),
    /// An expansion or a substitution, as written.
    Built(String),
}

/// PURE. The parts of a name as written, quotes and escapes taken off.
fn name_parts(written: &str) -> Vec<NamePart> {
    let chars: Vec<char> = written.chars().collect();
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut at = 0;
    while at < chars.len() {
        let start = at;
        let closed = |open: char, close: char, from: usize| {
            let mut depth = 0usize;
            for (index, c) in chars.iter().enumerate().skip(from) {
                if *c == close {
                    if depth <= 1 {
                        return index + 1;
                    }
                    depth -= 1;
                } else if *c == open {
                    depth += 1;
                }
            }
            chars.len()
        };
        match (chars[at], chars.get(at + 1)) {
            ('$', Some('{')) => at = closed('{', '}', at + 1),
            ('$', Some('(')) => at = closed('(', ')', at + 1),
            ('$', Some('\'')) => at = closed('\0', '\'', at + 2),
            ('$', Some(c)) if c.is_ascii_alphabetic() || *c == '_' => {
                at += 1;
                while chars
                    .get(at)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    at += 1;
                }
            }
            ('$', Some(_)) => at += 2,
            ('`', _) => at = closed('\0', '`', at + 1),
            ('"' | '\'' | '\\', _) => {
                at += 1;
                continue;
            }
            (c, _) => {
                text.push(c);
                at += 1;
                continue;
            }
        }
        if !text.is_empty() {
            parts.push(NamePart::Text(std::mem::take(&mut text)));
        }
        parts.push(NamePart::Built(chars[start..at].iter().collect()));
    }
    if !text.is_empty() {
        parts.push(NamePart::Text(text));
    }
    parts
}

/// The programs that turn text into other text no word of the line shows.
const DECODERS: &[&str] = &["base64", "base32", "xxd", "rev"];

/// How many words of the text one expansion of a name may be put together
/// from.
const PIECES_OF_A_NAME: usize = 3;

/// The programs that, run where the name stands, write one no word shows.
const REWRITERS: &[&str] = &["sed", "awk", "perl", "python", "python3", "ruby", "node"];

/// How an expansion changes the words it is made from.
#[derive(Clone, Copy, Default)]
struct Change {
    /// In capitals: `${x^^}`, `tr a-z A-Z`.
    raises: bool,
    /// Cut or edited: `${x#X}`, `${x%S}`, `${x:1:6}`, `${x/-/}`.
    cuts: bool,
    /// Into what the words do not show.
    any: bool,
    /// Into a count (`$#`, `${#x}`), which no name of an editor holds.
    counts: bool,
}

impl Change {
    fn of(built: &str) -> Self {
        let word = |name: &str| {
            built
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|word| word == name)
        };
        let sets: String = built
            .chars()
            .filter(|c| !matches!(c, '\'' | '"' | '[' | ']' | ':'))
            .collect();
        let raising = ["tr a-z A-Z", "tr lower upper"]
            .iter()
            .any(|sets_named| sets.contains(sets_named));
        Self {
            raises: raising
                || (built.starts_with("${")
                    && ["^", "@U}", "@u}"].iter().any(|to| built.contains(to))),
            cuts: built
                .strip_prefix("${")
                .and_then(|inside| {
                    inside
                        .find(|c: char| !(c.is_ascii_alphanumeric() || "_@*[]".contains(c)))
                        .map(|at| &inside[at..])
                })
                .is_some_and(|edit| {
                    edit.starts_with(['#', '%', '/'])
                        || (edit.starts_with(':') && !edit[1..].starts_with(['-', '+', '=', '?']))
                }),
            any: (built.starts_with("$'") && built.contains('\\'))
                || (word("tr") && !raising)
                || REWRITERS.iter().any(|program| word(program)),
            counts: built == "$#" || built.starts_with("${#"),
        }
    }

    /// The change of `built` and, where it is a variable, of the values
    /// `texts` set that variable to before (`n=${a^^}; export "$n=sh"`). Each
    /// variable is followed once, however many assignments name it.
    fn of_value(built: &str, texts: &[String]) -> Self {
        let mut change = Self::of(built);
        let mut seen: Vec<String> = variable_of(built).into_iter().collect();
        let mut next = 0;
        while let Some(name) = seen.get(next).filter(|_| next < VARIABLES_FOLLOWED) {
            let set = format!("{name}=");
            next += 1;
            for text in texts {
                for (at, _) in text.match_indices(&set) {
                    if text[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                        continue;
                    }
                    let value = &text[at + set.len()..];
                    let value = value.split('\n').next().unwrap_or(value);
                    let end = value
                        .char_indices()
                        .nth(LONGEST_VALUE)
                        .map_or(value.len(), |(at, _)| at);
                    for part in name_parts(&value[..end]) {
                        let NamePart::Built(part) = part else {
                            continue;
                        };
                        let earlier = Self::of(&part);
                        change.raises |= earlier.raises;
                        change.cuts |= earlier.cuts;
                        change.any |= earlier.any;
                        if let Some(name) = variable_of(&part).filter(|name| !seen.contains(name)) {
                            seen.push(name);
                        }
                    }
                }
            }
        }
        change
    }
}

/// PURE. The variable an expansion reads: `n` of `$n`, `${n}`, `${n#x}` and
/// `${n[0]}`; `None` for a substitution or a parameter with no name.
fn variable_of(built: &str) -> Option<String> {
    let inside = built.strip_prefix('$')?;
    let inside = inside.strip_prefix('{').unwrap_or(inside);
    let name: String = inside
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    is_name(&name).then_some(name)
}

/// How many variables back a value is followed.
const VARIABLES_FOLLOWED: usize = 8;

/// How much of a value set before is read for what changes it.
const LONGEST_VALUE: usize = 1024;

thread_local! {
    /// The texts around the one being judged ([`with_text_around`]).
    static TEXT_AROUND: std::cell::RefCell<Vec<std::sync::Arc<str>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Runs `judge` with `texts` kept as the ones around what it judges: the line
/// that runs a script and hands it its arguments and its input, the script a
/// function or a substitution is read out of. A name a setter builds may come
/// from any of them (`bash s.sh GIT_EDITOR sh`, where `s.sh` runs `export
/// "$1=$2"`).
pub(crate) fn with_text_around<T>(
    texts: impl IntoIterator<Item = std::sync::Arc<str>>,
    judge: impl FnOnce() -> T,
) -> T {
    struct Restore(usize);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEXT_AROUND.with(|held| held.borrow_mut().truncate(self.0));
        }
    }
    let _restore = Restore(TEXT_AROUND.with(|held| held.borrow().len()));
    TEXT_AROUND.with(|held| held.borrow_mut().extend(texts));
    judge()
}

/// The texts around the one being judged.
pub(super) fn texts_around() -> Vec<std::sync::Arc<str>> {
    TEXT_AROUND.with(|held| held.borrow().clone())
}

/// The texts around the one being judged, for a thread that judges a script
/// the line runs: none where the script hands no setter a name it builds, so
/// that its reading is the same whatever line runs it.
pub(crate) fn text_around(script: &str) -> Vec<std::sync::Arc<str>> {
    if !may_build_a_set_name(script) {
        return Vec::new();
    }
    crate::kept::answers_by(crate::kept::TEXTS);
    texts_around()
}

/// Whether `text` gives `program` a meaning of its own, with any blanks bash
/// takes between the words.
fn defines(text: &str, program: &str) -> bool {
    let after = |at: usize| text[at + program.len()..].trim_start();
    let before = |at: usize| text[..at].trim_end();
    text.match_indices(program).any(|(at, _)| {
        after(at).starts_with('(')
            || after(at).starts_with('=') && text.contains("alias")
            || before(at).ends_with("function")
    })
}

/// `text` with the names its own assignments to an editor's variable give
/// (`GIT_EDITOR=vim git commit`) blanked: each is judged as the editor it
/// sets, and is no word a setter elsewhere could be handed. One an argument
/// (`put GIT_EDITOR=sh`), a here-document or a file holds stays.
fn own_assignments_blanked(text: &str) -> std::borrow::Cow<'_, str> {
    if !EDITOR_VARIABLES
        .iter()
        .any(|name| text.contains(&format!("{name}=")))
    {
        return text.into();
    }
    let Some((tree, _)) = super::parse_line(text) else {
        return text.into();
    };
    let mut assignments = Vec::new();
    collect_nodes_of_kind(tree.root_node(), "variable_assignment", &mut assignments, 0);
    let mut blanked = text.as_bytes().to_vec();
    for name in assignments
        .into_iter()
        .filter_map(|assignment| assignment.child_by_field_name("name"))
    {
        if EDITOR_VARIABLES.contains(&&text[name.byte_range()]) {
            blanked[name.byte_range()].fill(b' ');
        }
    }
    String::from_utf8(blanked).map_or_else(|_| text.into(), Into::into)
}

/// How many files a name is looked for in.
const FILES_WITH_NAMES: usize = 64;

/// The longest line whose words are all looked for as files: the line that
/// runs a script. In a longer text only what a redirection or a program that
/// prints a file names is.
const A_LINE: usize = 4096;

/// PURE. The files a text may take its input from, as written: what `<` and
/// the programs that print a file name, and, in a line, every word (`bash
/// s.sh names.txt`, whose script reads `$1`).
fn files_named(text: &str) -> Vec<String> {
    const PRINT_A_FILE: &[&str] = &["cat", "head", "tail", "tac", "grep", "sort", "jq", "cut"];
    let line = text.len() <= A_LINE;
    let mut files = Vec::new();
    let mut prints = false;
    let mut fed = false;
    for word in crate::threats::shell_tokens_with_braces(text) {
        let bare = word
            .strip_prefix("$(")
            .unwrap_or(&word)
            .trim_matches(['(', ')', ';', '&', '|', '`', '"', '\'']);
        let redirected = word
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .strip_prefix('<')
            .filter(|rest| !rest.starts_with(['<', '(']));
        if let Some(file) = redirected {
            fed = file.is_empty();
            if !fed {
                files.push(file.trim_matches(['"', '\'', ')', ';']).to_owned());
            }
            continue;
        }
        if (line || fed || prints) && !bare.is_empty() && !bare.starts_with('-') {
            files.push(bare.to_owned());
        }
        fed = false;
        prints = PRINT_A_FILE.contains(&crate::threats::token_basename(bare))
            || (prints && !word.ends_with([';', '&', '|', ')']));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    files
        .into_iter()
        .map(|file| {
            for (from, to) in [
                ("~/", format!("{home}/")),
                ("$HOME/", format!("{home}/")),
                ("${HOME}/", format!("{home}/")),
                ("$PWD/", String::new()),
                ("${PWD}/", String::new()),
            ] {
                if let Some(rest) = file.strip_prefix(from) {
                    return format!("{to}{rest}");
                }
            }
            file
        })
        .filter(|file| !file.contains(['$', '`', '*', '\n']))
        .collect()
}

/// `text` without the lines whose `base64` is only the last word handed to a
/// program the text does not define (`_savedeployconf KEY "$KEY" "base64"`,
/// a setting's format): nothing there runs it. A word a shell builtin, a
/// runner or a function of the text is handed may be run later, and stays.
fn decoder_words_kept(text: &str) -> std::borrow::Cow<'_, str> {
    const KEEPS_ITS_WORDS: &[&str] = &[
        "set", "local", "declare", "typeset", "export", "readonly", "for", "select", "case",
        "alias", "if", "then", "elif", "else", "while", "until", "do", "function", "trap",
        "getopts", "printf", "echo", "let", "unset", "coproc", "enable", "hash", "bind",
        "complete", "shift", "return", "busybox", "nice", "setsid", "stdbuf", "ionice", "strace",
        "watch", "find", "script", "unshare", "flock", "runuser", "logger",
    ];
    if !text.contains("base64") || text.contains("$(\n") || text.contains("`\n") {
        return text.into();
    }
    crate::kept::answers_by(crate::kept::TEXTS);
    let around = texts_around();
    let defined = |program: &str| {
        around
            .iter()
            .map(AsRef::as_ref)
            .chain([text])
            .any(|text| defines(text, program))
    };
    let mut goes_on = false;
    let kept: Vec<&str> = text
        .split('\n')
        .filter(|line| {
            let line = line.trim();
            let continued = std::mem::replace(&mut goes_on, line.ends_with('\\'));
            let Some(before) = [" \"base64\"", " 'base64'", " base64"]
                .iter()
                .find_map(|word| line.strip_suffix(word))
            else {
                return true;
            };
            let program = before.split_whitespace().next().unwrap_or_default();
            continued
                || !is_name(program)
                || KEEPS_ITS_WORDS.contains(&program)
                || before.contains([';', '&', '(', ')', '<', '\\'])
                || before.matches('"').count() % 2 == 1
                || before.matches('\'').count() % 2 == 1
                || before.contains("base64")
                || may_run_its_input(before)
                || defined(program)
        })
        .collect();
    kept.join("\n").into()
}

/// Whether a text takes names from the variables there are, which its words
/// do not show: `${!EDIT*}`, or a list of them piped on (`env | while read
/// n`).
fn lists_variables(text: &str) -> bool {
    static LISTS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"\$\{!\w+[*@]\}|\bcompgen\b|\b(?:env|printenv|export -p|declare -[px]+|typeset -[px]+|set)[ \t]*\|[^|]",
        )
        .expect("static pattern")
    });
    LISTS.is_match(text)
}

/// The words a text holds, that an expansion of a name it builds may hold.
#[derive(Default)]
struct WordsHeld {
    words: std::collections::HashSet<String>,
    /// The words a name may be put together from: those of no comment line,
    /// where prose holds the pieces of any short name (`DO NOT EDIT`, `OR`).
    pieces: std::collections::HashSet<String>,
    /// The line decodes something, or turns it round: what no word shows.
    decodes: bool,
    /// A file the names may come from was not read.
    unread: bool,
    /// A name declared `-u` is in capitals whatever it is handed.
    raises: bool,
    /// The text between two spaces with only the letters of a name kept: what
    /// `${x/-/}` and `${x#X}` take their name from.
    squeezed: Vec<String>,
    /// The texts the names are read from, files aside.
    texts: Vec<String>,
}

impl WordsHeld {
    /// The words of `text`, of the texts around it and of the files they read
    /// ([`files_named`]), opened where the command runs.
    fn read(text: &str) -> Self {
        let mut held = Self::default();
        crate::kept::answers_by(crate::kept::TEXTS);
        let mut texts = texts_around();
        texts.push(text.into());
        texts.sort();
        texts.dedup();
        let mut files: Vec<String> = texts.iter().flat_map(|text| files_named(text)).collect();
        files.sort();
        files.dedup();
        for text in &texts {
            held.add(&own_assignments_blanked(text));
            held.texts.push(text.to_string());
        }
        let mut read = 0;
        for file in files {
            match crate::threats::text_of_a_file(&file) {
                Ok(Some(text)) if read < FILES_WITH_NAMES => {
                    held.add(&text);
                    read += 1;
                }
                Ok(None) => {}
                // A file there the guard does not read (too long, not
                // opened), or one more than it reads: what name it holds is
                // not known.
                Ok(Some(_)) | Err(()) => {
                    held.decodes = true;
                    held.unread = true;
                }
            }
        }
        held
    }

    /// Whether a word is `name` as it stands, or one not read may be.
    fn says(&self, name: &str) -> bool {
        self.unread || self.words.contains(name)
    }

    fn add(&mut self, text: &str) {
        self.squeezed.extend(text.split_whitespace().map(|word| {
            word.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
        }));
        // A program by its name, not a word another one is spelled with
        // (`git rev-parse`, `base64_url`).
        self.decodes |= decoder_words_kept(text)
            .split(|c: char| !(c.is_ascii_alphanumeric() || "_-./".contains(c)))
            .any(|word| DECODERS.contains(&crate::threats::token_basename(word)))
            || lists_variables(text);
        self.raises |= text.contains("declare -u") || text.contains("typeset -u");
        for line in text.split('\n') {
            let comment = line.trim_start().starts_with('#');
            for word in words_written(line) {
                if !comment {
                    self.pieces.insert(word.to_owned());
                }
                self.words.insert(word.to_owned());
            }
        }
    }

    /// Whether `piece` is a word of the text, or up to `pieces` of them in a
    /// row, each as `change` leaves it.
    fn give(&self, piece: &str, pieces: usize, change: Change) -> bool {
        let is_there = |words: &std::collections::HashSet<String>, word: &str| {
            words.contains(word)
                || ((self.raises || change.raises) && words.contains(&word.to_ascii_lowercase()))
        };
        piece.is_empty()
            || (change.cuts && self.squeezed.iter().any(|held| held.contains(piece)))
            || (pieces == PIECES_OF_A_NAME && is_there(&self.words, piece))
            || is_there(&self.pieces, piece)
            || pieces > 1
                && (1..piece.len()).any(|at| {
                    is_there(&self.pieces, &piece[..at])
                        && self.give(&piece[at..], pieces - 1, change)
                })
    }
}

/// PURE. The words of a line: its runs of the characters a name is written
/// with. `$EDITOR` and `${EDITOR}` read the variable, and are no text of it.
fn words_written(line: &str) -> impl Iterator<Item = &str> {
    let mut at = 0;
    std::iter::from_fn(move || loop {
        let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let start = at + line[at..].find(part)?;
        let end = line[start..]
            .find(|c| !part(c))
            .map_or(line.len(), |length| start + length);
        at = end;
        let before = &line[..start];
        if !(before.ends_with('$') || before.ends_with("${")) {
            return Some(&line[start..end]);
        }
    })
}

/// PURE. Whether a name a setter is handed, `written` with an expansion or a
/// substitution, may be `name`: its fixed parts are `name`'s, and what each
/// expansion would have to hold is there to be held, as a word of the text (a
/// value, an argument, the words of a substitution; `X=EDI; read ${X}TOR`) or
/// put together from a few. A script that sets a variable its caller names
/// (`export "$1=$2"`) and nowhere writes the name of an editor's variable
/// gives git no editor: a value nobody put there is no assignment. A name
/// decoded on the line is any name.
fn may_be_the_name(written: &str, name: &str, held: &WordsHeld) -> bool {
    // The places in `name` the parts read so far may end at: one pass a part,
    // however many expansions the name is built from.
    let mut ends = vec![false; name.len() + 1];
    ends[0] = true;
    for part in name_parts(written) {
        // The name ends where the value starts: the words of a line that
        // follows are read with a `read` (`read k v`, then `export "$k=$v"`).
        let (part, value) = match part {
            NamePart::Text(text) => match text.find(['=', '+', '[']) {
                Some(at) => (NamePart::Text(text[..at].to_owned()), true),
                None => (NamePart::Text(text), false),
            },
            built => (built, false),
        };
        let mut next = vec![false; name.len() + 1];
        for at in (0..ends.len()).filter(|at| ends[*at]) {
            match &part {
                NamePart::Text(text) => {
                    if name[at..].starts_with(text.as_str()) {
                        next[at + text.len()] = true;
                    }
                }
                NamePart::Built(built) => {
                    let change = Change::of_value(built, &held.texts);
                    if change.counts {
                        continue;
                    }
                    let any = held.decodes || change.any;
                    for end in at..ends.len() {
                        next[end] |= any || held.give(&name[at..end], PIECES_OF_A_NAME, change);
                    }
                }
            }
        }
        ends = next;
        if value {
            break;
        }
    }
    ends[name.len()]
}

/// PURE. Whether `word` is a shell variable name.
fn is_name(word: &str) -> bool {
    let mut chars = word.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// PURE. The words that name what `setter` sets among the words it is
/// `handed`: past its options and the values they take (`read -p PROMPT`,
/// `mapfile -C CALLBACK`), with the name an option takes (`read -a NAME`,
/// `printf -v NAME`, glued or not), skipping redirections and their targets
/// (`read x <<< "$y"`); the part before `=` of a declaration; the second
/// word of `getopts`.
fn names_handed<'w>(setter: &str, handed: &'w [String]) -> Vec<&'w str> {
    let (takes_value, takes_name) = match setter {
        "read" => ("dinNptu", "a"),
        "mapfile" | "readarray" => ("dnOsuCc", ""),
        "printf" => ("", "v"),
        _ => ("", ""),
    };
    let declaration = matches!(
        setter,
        "declare" | "typeset" | "local" | "export" | "readonly"
    );
    let mut names = Vec::new();
    let mut options = true;
    let mut skip = false;
    let mut next_is_name = false;
    let mut plain = 0usize;
    for word in handed {
        if skip {
            skip = false;
            continue;
        }
        if next_is_name {
            names.push(word.as_str());
            next_is_name = false;
            continue;
        }
        if let Some(alone) = redirection(word) {
            skip = alone;
            continue;
        }
        if options && word == "--" {
            options = false;
            continue;
        }
        if options
            && word.len() > 1
            && (word.starts_with('-') || (declaration && word.starts_with('+')))
        {
            let letters = &word[1..];
            for (index, letter) in letters.char_indices() {
                let rest = &letters[index + letter.len_utf8()..];
                if takes_name.contains(letter) {
                    if rest.is_empty() {
                        next_is_name = true;
                    } else {
                        names.push(rest);
                    }
                    break;
                }
                if takes_value.contains(letter) {
                    skip = rest.is_empty();
                    break;
                }
            }
            continue;
        }
        options = false;
        if setter == "printf" {
            break;
        }
        plain += 1;
        if setter == "getopts" {
            if plain == 2 {
                names.push(word.as_str());
            }
        } else if declaration {
            let name = word.split('=').next().unwrap_or_default();
            names.push(name.trim_end_matches('+'));
        } else {
            names.push(word.as_str());
        }
    }
    names
}

/// PURE. `text` with a `;` for each line break that ends a command: one
/// outside quotes and comments, not escaped. `None` where a quote is left
/// open, so that where a command ends is not known.
fn commands_apart(text: &str) -> Option<String> {
    let mut apart = String::with_capacity(text.len() + 64);
    let mut quote = None;
    let mut comment = false;
    let mut before = '\n';
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if comment {
            if c != '\n' {
                continue;
            }
            comment = false;
        }
        match (quote, c) {
            (Some('\''), '\\') => apart.push(c),
            (_, '\\') => {
                apart.push(c);
                before = chars.next().unwrap_or(' ');
                apart.push(before);
                continue;
            }
            (Some(open), _) => {
                apart.push(c);
                if c == open {
                    quote = None;
                }
            }
            (None, '\'' | '"') => {
                quote = Some(c);
                apart.push(c);
            }
            (None, '#') if before.is_whitespace() || matches!(before, ';' | '(') => comment = true,
            (None, '\n') => apart.push_str(" ; "),
            (None, _) => apart.push(c),
        }
        before = c;
    }
    quote.is_none().then_some(apart)
}

/// The names the setters of `text` are handed by an expansion, as written
/// ([`names_handed`]), each command read apart: a line that only exports a
/// name hands nothing of the next one to it.
fn names_built(text: &str) -> Vec<String> {
    if !may_build_a_set_name(text) {
        return Vec::new();
    }
    let apart = commands_apart(text).unwrap_or_else(|| text.to_owned());
    let raw = crate::threats::shell_tokens_with_braces(&apart);
    let words: Vec<String> = raw
        .iter()
        .map(|word| word.trim_end_matches([';', '&', '|']).to_string())
        .collect();
    let mut built: Vec<String> = Vec::new();
    let mut at = 0;
    while at < words.len() {
        let mut end = at;
        while end < words.len() && !(end > at && ends_a_command(&raw[end - 1])) {
            end += 1;
        }
        let first = at + setter_place(&words[at..end]);
        if first < end && NAME_SETTERS.contains(&words[first].as_str()) {
            for name in names_handed(&words[first], &words[first + 1..end]) {
                if built_name(name) && !built.iter().any(|seen| seen == name) {
                    built.push(name.to_owned());
                }
            }
        }
        at = end.max(at + 1);
    }
    built
}

/// PURE. Whether a word ends the command before the next one.
fn ends_a_command(word: &str) -> bool {
    matches!(
        word,
        ";" | "&&" | "||" | "|" | "&" | "(" | "{" | "!" | "then" | "do" | "else"
    ) || word.ends_with([';', '&', '|'])
}

/// PURE. Where the name of a command stands in its words: past `builtin`,
/// `command` and the assignments in front of it.
fn setter_place(command: &[String]) -> usize {
    command
        .iter()
        .take_while(|word| {
            matches!(word.as_str(), "builtin" | "command" | "-p" | "!")
                || word
                    .split_once('=')
                    .is_some_and(|(name, _)| is_name(name.trim_end_matches('+')))
        })
        .count()
}

/// Whether a line may hand a setter a name it builds (`read $X`): a cheap
/// test on the text, before the parse.
fn may_build_a_set_name(line: &str) -> bool {
    line.contains(['$', '`']) && NAME_SETTERS.iter().any(|setter| line.contains(setter))
}

/// One reading of how a line may set its variables ([`LineSetters`]).
struct SetterReading {
    words: Vec<String>,
    assigned: Vec<String>,
    builds_names: bool,
    /// A declaration builtin runs: a word it is handed that names a
    /// variable beside `=` sets it, however quoted.
    declares: bool,
    /// The names setters are handed by an expansion, as written: any of them
    /// may be a name the text gives them ([`may_be_the_name`]).
    built: Vec<String>,
    held: WordsHeld,
}

impl SetterReading {
    fn read(line: &str, assignments: &[Assignment]) -> Self {
        let raw = crate::threats::shell_tokens_with_braces(line);
        let separates = ends_a_command;
        let mut words: Vec<String> = raw
            .iter()
            .map(|word| word.trim_end_matches([';', '&', '|']).to_string())
            .collect();
        let mut builds_names = words.iter().enumerate().any(|(at, word)| {
            let command_place = at == 0 || separates(&raw[at - 1]);
            (command_place && matches!(word.as_str(), "eval" | "source" | "."))
                || (word.starts_with('-')
                    && !word.starts_with("--")
                    && word.contains('n')
                    && words[..at]
                        .iter()
                        .any(|before| matches!(before.as_str(), "declare" | "typeset" | "local")))
        });
        let mut declares = false;
        let mut trap_code = Vec::new();
        // Each simple command: its name past `builtin`, `command` and the
        // assignments in front of it, and the words it is handed.
        let mut at = 0;
        while at < words.len() {
            let mut end = at;
            while end < words.len() && !(end > at && separates(&raw[end - 1])) {
                end += 1;
            }
            let first = at + setter_place(&words[at..end]);
            if first < end {
                let name = words[first].as_str();
                let handed = &words[first + 1..end];
                if name == "trap" {
                    builds_names = true;
                    trap_code.extend(handed.iter().filter(|word| !word.starts_with('-')).cloned());
                }
                if matches!(
                    name,
                    "declare" | "typeset" | "local" | "export" | "readonly"
                ) {
                    declares = true;
                }
            }
            at = end.max(at + 1);
        }
        let mut built = names_built(line);
        for code in &trap_code {
            built.extend(names_built(code));
        }
        words.extend(
            trap_code
                .iter()
                .flat_map(|code| crate::threats::shell_tokens_with_braces(code))
                .map(|word| word.trim_end_matches([';', '&', '|']).to_string()),
        );
        Self {
            words,
            assigned: assignments.iter().map(|(name, ..)| name.clone()).collect(),
            builds_names,
            declares,
            held: if built.is_empty() {
                WordsHeld::default()
            } else {
                WordsHeld::read(line)
            },
            built,
        }
    }

    /// How many assignments of the parse give `name` a value.
    fn assignments(&self, name: &str) -> usize {
        self.assigned.iter().filter(|set| *set == name).count()
    }

    /// Whether something other than an assignment of the parse may give
    /// `name` a value.
    fn set_otherwise(&self, name: &str) -> bool {
        self.set_by_its_name(name)
            || self
                .built
                .iter()
                .any(|written| may_be_the_name(written, name, &self.held))
    }

    /// Whether a word that is no assignment of the parse names `name` where
    /// it is given a value.
    fn set_by_its_name(&self, name: &str) -> bool {
        let named_beside_equals = self
            .words
            .iter()
            .filter(|word| {
                word.strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with('=') || rest.starts_with("+="))
                    || word
                        .strip_suffix(name)
                        .is_some_and(|rest| rest.ends_with('='))
            })
            .count();
        ((self.builds_names || self.declares) && named_beside_equals > self.assignments(name))
            || self.words.iter().enumerate().any(|(at, word)| {
                let keeps = at > 0
                    && matches!(
                        self.words[at - 1].as_str(),
                        "export" | "readonly" | "unset" | "-u" | "--unset"
                    );
                let alone = word == name && !keeps;
                let glued = word.len() > name.len() + 1
                    && word.starts_with('-')
                    && !word.starts_with("--")
                    && word.ends_with(name)
                    && word[1..word.len() - name.len()]
                        .chars()
                        .all(|c| c.is_ascii_alphabetic());
                let defaulted =
                    word.contains(&format!("${{{name}:=")) || word.contains(&format!("${{{name}="));
                alone || glued || defaulted
            })
    }

    /// Whether the line sets `name` in one place, by an assignment of the
    /// parse, and builds no names: only then does the value its words show
    /// stand for the variable at a later word.
    fn set_once_plainly(&self, name: &str) -> bool {
        !self.builds_names
            && self.built.is_empty()
            && self.assignments(name) == 1
            && !self.set_otherwise(name)
    }
}

/// The lines git runs of a line's messages and aliases, as shell lines: the
/// message of a git whose editor is a shell (or, for an interpreter, a
/// line that hands the message to that interpreter as code), and the line
/// an alias that starts with `!` runs with the words after it.
pub(super) fn message_lines(
    root: tree_sitter::Node<'_>,
    bytes: &[u8],
    commands: &[tree_sitter::Node<'_>],
    assignments: &[Assignment],
) -> Vec<String> {
    let mut lines = Vec::new();
    let text = std::str::from_utf8(bytes).ok();
    for call in git_calls(bytes, commands, assignments) {
        let GitCall {
            command,
            git,
            settings,
            environment,
        } = call;
        let mut editors: Vec<String> = settings
            .iter()
            .filter(|(key, _)| EDITOR_SETTINGS.contains(&key.as_str()))
            .map(|(_, value)| value.clone())
            .collect();
        editors.extend(
            environment
                .iter()
                .filter(|(name, _)| EDITOR_VARIABLES.contains(&name.as_str()))
                .map(|(_, value)| value.clone()),
        );
        let Some(subcommand) = git.subcommand.as_deref().filter(|name| *name != "config") else {
            continue;
        };
        // An alias that starts with `!`: the line it runs, alone and in the
        // place of the git command, where what the line feeds git on its
        // input is what the alias reads.
        for alias in alias_runs(&settings, subcommand) {
            for run in alias_lines(&alias, &git.rest) {
                let in_place = text.and_then(|text| {
                    Some(format!(
                        "{}{run}{}",
                        text.get(..command.start_byte())?,
                        text.get(words_end(command)..)?
                    ))
                });
                if let Some(in_place) = in_place.filter(|line| *line != run) {
                    lines.push(in_place);
                }
                lines.push(run);
            }
        }
        if !MESSAGE_SUBCOMMANDS.contains(&subcommand) {
            continue;
        }
        let runs: Vec<Runs> = editors
            .iter()
            .filter_map(|editor| editor_runs(editor))
            .collect();
        if runs.is_empty() {
            continue;
        }
        let (mut messages, from_stdin) = message_texts(&git.rest);
        if from_stdin {
            messages.extend(stdin_texts(root, command, bytes));
        }
        if messages.is_empty() {
            continue;
        }
        let message = messages.join("\n\n");
        for run in runs {
            match run {
                Runs::Shell => lines.push(message.clone()),
                Runs::Code(program) => {
                    if let Some(line) = code_line(&program, &message) {
                        lines.push(line);
                    }
                }
            }
        }
    }
    lines.dedup();
    lines
}

/// The editors the line gives each git command, as `(the variable or the
/// setting that names it, the editor)`: `GIT_EDITOR`,
/// `GIT_SEQUENCE_EDITOR`, `VISUAL` and `EDITOR` from its environment, and
/// `core.editor` and `sequence.editor` from the settings the line gives it
/// (`-c`, `--config-env`, the environment's pairs, an earlier `git
/// config`). Every one of them, not only the one git picks first, and for
/// any git command, `git config --edit` included: which file git opens in
/// which editor depends on what the line does not show (an interactive
/// rebase opens the message editor for a `squash` or a `reword`,
/// `pull.rebase=interactive` in the repository's configuration makes a
/// `git pull` open the todo list). The file an editor is handed is never
/// on the line, so an editor that is a shell or an interpreter runs what
/// the line does not show ([`crate::threats::check_git_config_runs_program`]).
pub(crate) fn editors_given(source: &str) -> Vec<(String, String)> {
    let source = &*documents_written_blanked(source);
    let lower = source.to_ascii_lowercase();
    // A setter handed a name it builds may set an editor variable the text
    // names only in pieces (`X=EDI; read ${X}TOR <<< sh`), on the line as read
    // or as written.
    let builds_a_set_name = may_build_a_set_name(source)
        || super::flow::held_line().is_some_and(|written| may_build_a_set_name(&written));
    if !lower.contains("git")
        || !(lower.contains("editor") || lower.contains("visual") || builds_a_set_name)
    {
        return Vec::new();
    }
    let Some((tree, _)) = super::parse_line(source) else {
        return editors_unparsed(source);
    };
    let bytes = source.as_bytes();
    let mut commands = Vec::new();
    super::collect_all_commands(tree.root_node(), &mut commands, 0);
    let assignments = super::literal_assignments(tree.root_node(), bytes);
    let mut editors = Vec::new();
    for call in git_calls(bytes, &commands, &assignments) {
        editors.extend(
            call.environment
                .into_iter()
                .filter(|(name, _)| EDITOR_VARIABLES.contains(&name.as_str())),
        );
        editors.extend(
            call.settings
                .into_iter()
                .filter(|(key, _)| EDITOR_SETTINGS.contains(&key.as_str())),
        );
    }
    editors.dedup();
    editors
}

/// Whether an operator line may run the here-document it opens, or hand it to
/// a program that does: a pipe, a shell, an interpreter, a builtin that reads
/// code, a program that runs another or writes what it is fed where the line
/// says.
fn may_run_its_input(line: &str) -> bool {
    const HANDS_ON: &[&str] = &[
        "cat", "tee", "ssh", "su", "sudo", "doas", "env", "exec", "eval", "source", ".", "xargs",
        "docker", "podman", "kubectl", "nsenter", "chroot", "at", "batch", "crontab", "git", "dd",
        "command", "builtin", "nohup", "time", "timeout", "parallel", "read", "mapfile", "patch",
    ];
    line.contains(['|', '`', '>'])
        || line.contains("$(")
        || crate::threats::shell_tokens_with_braces(line)
            .iter()
            .any(|word| {
                let name = normalized_command_name(word);
                HANDS_ON.contains(&name.as_str())
                    || is_shell_name(&name)
                    || is_code_language(interpreter_language(&name))
            })
}

/// `source` with the body of each here-document blanked that the text only
/// hands to a program it does not define, where the line that opens it goes
/// on to the next (`write_script x.sh <<-EOF &&`): the grammar reads such a
/// body as commands of the text itself, though the same body without the
/// `&&` is read as the input it is. A body a shell, an interpreter or a
/// program that runs or writes its input is handed keeps its text, as does
/// one that runs a substitution.
fn documents_written_blanked(source: &str) -> std::borrow::Cow<'_, str> {
    if !source.contains("<<") {
        return source.into();
    }
    let mut blanked = String::with_capacity(source.len());
    let mut changed = false;
    let mut lines = source.split_inclusive('\n');
    while let Some(line) = lines.next() {
        blanked.push_str(line);
        let opens = line.trim_end();
        if !(opens.ends_with("&&") || opens.ends_with("||")) || opens.matches("<<").count() != 1 {
            continue;
        }
        let Some((before, after)) = opens.split_once("<<") else {
            continue;
        };
        let (tabs, after) = match after.strip_prefix('-') {
            Some(after) => (true, after),
            None => (false, after),
        };
        let delimiter = after.trim_end_matches(['&', '|']).trim();
        let tag = delimiter.trim_matches(['"', '\'', '\\']);
        let program = before.split_whitespace().next().unwrap_or_default();
        if !is_name(tag) || !is_name(program) || may_run_its_input(before) {
            continue;
        }
        let defined = [format!("{program}()"), format!("{program} ()")]
            .iter()
            .any(|definition| source.contains(definition))
            || source.contains(&format!("function {program}"))
            || source.contains(&format!("alias {program}="));
        if defined {
            continue;
        }
        let rest = &source[blanked.len()..];
        let mut end = 0;
        let mut closed = false;
        for body in rest.split_inclusive('\n') {
            let last = body.trim_end_matches('\n');
            let last = if tabs {
                last.trim_start_matches('\t')
            } else {
                last
            };
            if last == tag {
                closed = true;
                break;
            }
            end += body.len();
        }
        // The file it writes, run after it, runs the body.
        let runs = |written: &str| {
            let later = crate::threats::shell_tokens_with_braces(&rest[end..]);
            let name = crate::threats::token_basename(written);
            later.iter().enumerate().any(|(at, word)| {
                let word = word.trim_end_matches([';', '&', '|', ')']);
                crate::threats::token_basename(word) == name
                    && (word.starts_with("./")
                        || at > 0 && {
                            let before = normalized_command_name(&later[at - 1]);
                            is_shell_name(&before)
                                || matches!(before.as_str(), "." | "source" | "exec" | "sudo")
                                || before.starts_with('-')
                                || is_code_language(interpreter_language(&before))
                        })
            })
        };
        if before.split_whitespace().skip(1).any(runs) {
            continue;
        }
        let body = &rest[..end];
        let expands = delimiter == tag;
        if !closed || (expands && (body.contains('`') || body.contains("$("))) {
            continue;
        }
        blanked.extend(
            body.chars().flat_map(|c| {
                std::iter::repeat_n(if c == '\n' { '\n' } else { ' ' }, c.len_utf8())
            }),
        );
        changed = true;
        lines = source[blanked.len()..].split_inclusive('\n');
    }
    if changed {
        blanked.into()
    } else {
        source.into()
    }
}

/// The editors a line the grammar does not read gives git, from its words
/// (`select E in sh; do break; done <<< 1; GIT_EDITOR=$E git commit -e`
/// failed the parse, and the line gave git no editor at all): an editor
/// variable a word assigns, with its value as written, where no assignment
/// stands for a variable; and one the words may set otherwise (`select
/// GIT_EDITOR in sh`, `read GIT_EDITOR`), as a program the line does not
/// name.
fn editors_unparsed(source: &str) -> Vec<(String, String)> {
    let setters = LineSetters::read(source, &[]);
    let mut editors = Vec::new();
    for word in crate::threats::shell_tokens_with_braces(source) {
        let word = word.trim_end_matches([';', '&', '|']);
        if let Some((name, value)) = word.split_once('=') {
            if EDITOR_VARIABLES.contains(&name) {
                editors.push((name.to_owned(), value.to_owned()));
            }
        }
    }
    for name in EDITOR_VARIABLES {
        if let Some(value) = setters.value_set_otherwise(name) {
            editors.push(((*name).to_owned(), value));
        }
    }
    editors.dedup();
    editors
}

/// Where the words of `command` end: a here-string or a redirect the
/// grammar keeps inside the command (`git x <<< 'text'`) stays after the
/// line an alias runs in its place.
fn words_end(command: tree_sitter::Node<'_>) -> usize {
    let mut cursor = command.walk();
    command
        .children(&mut cursor)
        .filter(|child| !child.kind().ends_with("_redirect"))
        .map(|child| child.end_byte())
        .max()
        .unwrap_or_else(|| command.end_byte())
}

/// A git command's words read as git reads its own options.
#[derive(Debug, Default)]
struct Git {
    /// Each setting given with `-c`, as `(key in lower case, value)`.
    settings: Vec<(String, String)>,
    /// Each setting given with `--config-env`, as `(key in lower case,
    /// the variable that holds its value)`.
    config_env: Vec<(String, String)>,
    /// The subcommand, as written.
    subcommand: Option<String>,
    /// The words after the subcommand, quotes taken off.
    rest: Vec<String>,
}

fn read_git(args: &[String]) -> Git {
    let mut git = Git::default();
    let mut at = 0;
    while at < args.len() {
        let word = shell_literal_word(&args[at]);
        let config_env = if word == "--config-env" {
            at += 1;
            args.get(at).map(|value| shell_literal_word(value))
        } else {
            word.strip_prefix("--config-env=").map(str::to_owned)
        };
        if let Some(config_env) = config_env {
            at += 1;
            if let Some((key, variable)) = config_env.rsplit_once('=') {
                git.config_env
                    .push((key.to_ascii_lowercase(), variable.to_owned()));
            }
            continue;
        }
        let setting = if word == "-c" {
            at += 1;
            args.get(at).map(|value| shell_literal_word(value))
        } else if let Some(value) = word.strip_prefix("-c").filter(|value| !value.is_empty()) {
            Some(value.to_owned())
        } else if word.starts_with('-') {
            if GIT_OPTIONS_WITH_VALUE.contains(&word.as_str()) {
                at += 1;
            }
            at += 1;
            continue;
        } else {
            git.subcommand = Some(word);
            git.rest = args[at + 1..]
                .iter()
                .map(|value| shell_literal_word(value))
                .collect();
            break;
        };
        at += 1;
        let Some((key, value)) = setting.as_deref().and_then(|s| s.split_once('=')) else {
            continue;
        };
        git.settings
            .push((key.to_ascii_lowercase(), shell_literal_word(value)));
    }
    git
}

/// The editor or alias `git config [scope] [set] <key> <value>` sets, as
/// `(key in lower case, value)`.
fn config_setting(rest: &[String]) -> Option<(String, String)> {
    let at = rest.iter().position(|word| {
        let key = word.to_ascii_lowercase();
        EDITOR_SETTINGS.contains(&key.as_str()) || key.starts_with("alias.")
    })?;
    let value = rest.get(at + 1)?;
    Some((rest[at].to_ascii_lowercase(), value.clone()))
}

/// The settings `environment` gives git, as `(key in lower case, value)`:
/// the `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` pairs (git reads them
/// when `GIT_CONFIG_COUNT` covers them; the guard reads every pair), then
/// `GIT_CONFIG_PARAMETERS`, the form in which git hands its `-c` settings
/// to the gits it runs.
fn environment_settings(environment: &[(String, String)]) -> Vec<(String, String)> {
    let value_of = |index: &str| {
        environment
            .iter()
            .rev()
            .find(|(name, _)| name.strip_prefix("GIT_CONFIG_VALUE_") == Some(index))
            .map(|(_, value)| value.clone())
    };
    let mut settings: Vec<(String, String)> = environment
        .iter()
        .filter_map(|(name, key)| {
            let index = name.strip_prefix("GIT_CONFIG_KEY_")?;
            Some((key.to_ascii_lowercase(), value_of(index)?))
        })
        .collect();
    for (name, value) in environment {
        if name == "GIT_CONFIG_PARAMETERS" {
            settings.extend(parameter_settings(value));
        }
    }
    settings
}

/// The settings of a `GIT_CONFIG_PARAMETERS` value: single-quoted
/// `'key=value'` or `'key'='value'`, separated by spaces.
fn parameter_settings(value: &str) -> Vec<(String, String)> {
    let mut settings = Vec::new();
    let mut rest = value.trim_start();
    while let Some(after) = rest.strip_prefix('\'') {
        let Some(close) = after.find('\'') else {
            break;
        };
        let first = &after[..close];
        rest = &after[close + 1..];
        if let Some(pair) = rest.strip_prefix("='") {
            let Some(close) = pair.find('\'') else {
                break;
            };
            settings.push((first.to_ascii_lowercase(), pair[..close].to_owned()));
            rest = &pair[close + 1..];
        } else if let Some((key, value)) = first.split_once('=') {
            settings.push((key.to_ascii_lowercase(), value.to_owned()));
        }
        rest = rest.trim_start();
    }
    settings
}

/// The lines, without the `!`, of each alias named `subcommand` among
/// `settings` that starts with `!`.
fn alias_runs(settings: &[(String, String)], subcommand: &str) -> Vec<String> {
    let mut runs: Vec<String> = settings
        .iter()
        .filter(|(key, _)| {
            key.strip_prefix("alias.")
                .is_some_and(|name| name.eq_ignore_ascii_case(subcommand))
        })
        .filter_map(|(_, value)| value.strip_prefix('!').map(str::to_owned))
        .collect();
    runs.dedup();
    runs
}

/// What an editor command runs the file as, behind `env` and the other
/// wrappers: a shell's script, an interpreter's code, or nothing.
fn editor_runs(editor: &str) -> Option<Runs> {
    let words: Vec<String> = editor.split_whitespace().map(shell_literal_word).collect();
    let effective = effective_command_words(&words, 0)?;
    let name = normalized_command_name(&effective[0]);
    if is_shell_name(&name) {
        Some(Runs::Shell)
    } else if is_code_language(&name) {
        Some(Runs::Code(name))
    } else {
        None
    }
}

/// The texts of `-m`, `--message`, `-m<text>` and of a group of short
/// options that ends in `m` (`-am`), and whether the message is read
/// from stdin (`-F -`, `--file=-`). The grammar does not keep the `-`
/// of `-F - <<'EOF'` as a word, so a `-F` that ends the words reads stdin
/// too.
fn message_texts(rest: &[String]) -> (Vec<String>, bool) {
    let mut texts = Vec::new();
    let mut from_stdin = false;
    let mut at = 0;
    while at < rest.len() {
        let word = rest[at].as_str();
        if word == "--" {
            break;
        }
        let next = rest.get(at + 1);
        if let Some(value) = word.strip_prefix("--message=") {
            texts.push(shell_literal_word(value));
        } else if word == "--message" {
            texts.extend(next.cloned());
            at += 1;
        } else if matches!(word, "--file=-" | "-F-")
            || (matches!(word, "-F" | "--file") && next.is_none_or(|n| n == "-"))
        {
            from_stdin = true;
        } else if let Some(short) = word
            .strip_prefix('-')
            .filter(|s| !s.starts_with('-') && !s.is_empty())
        {
            if let Some(position) = short.find('m') {
                if short[..position].chars().all(|c| c.is_ascii_alphabetic()) {
                    let value = &short[position + 1..];
                    if value.is_empty() {
                        texts.extend(next.cloned());
                        at += 1;
                    } else {
                        texts.push(shell_literal_word(value));
                    }
                }
            }
        }
        at += 1;
    }
    (texts, from_stdin)
}

/// The texts of the here-documents and here-strings `command` reads on
/// stdin.
fn stdin_texts(
    root: tree_sitter::Node<'_>,
    command: tree_sitter::Node<'_>,
    bytes: &[u8],
) -> Vec<String> {
    let mut texts = Vec::new();
    for kind in ["heredoc_body", "herestring_redirect"] {
        let mut bodies = Vec::new();
        collect_nodes_of_kind(root, kind, &mut bodies, 0);
        for body in bodies {
            if heredoc_owner(body).is_some_and(|owner| owner.id() == command.id()) {
                texts.push(stdin_code_text(body, bytes));
            }
        }
    }
    texts
}

/// A line that hands `code` to `program` the way the guard reads inline
/// code: `python3 -c '...'`, `perl -e '...'`.
fn code_line(program: &str, code: &str) -> Option<String> {
    let flag = match interpreter_language(program) {
        "python" => "-c",
        "perl" | "ruby" | "node" | "lua" => "-e",
        "php" => "-r",
        "deno" => "eval",
        _ => return None,
    };
    Some(format!("{program} {flag} {}", single_quoted(code)))
}

/// The lines an alias that starts with `!` runs: its value with the words
/// after it appended, as git hands them to the shell, and its value with
/// `$1` ... `$9` and `$@` written out as those words.
fn alias_lines(alias: &str, words: &[String]) -> Vec<String> {
    let quoted: Vec<String> = words.iter().map(|word| single_quoted(word)).collect();
    let mut lines = Vec::new();
    if quoted.is_empty() {
        lines.push(alias.to_owned());
    } else {
        lines.push(format!("{alias} {}", quoted.join(" ")));
    }
    if alias.contains('$') {
        let mut written = alias.to_owned();
        let all = quoted.join(" ");
        for pattern in ["\"$@\"", "\"${@}\"", "$@", "${@}", "\"$*\"", "$*"] {
            written = written.replace(pattern, &all);
        }
        for (index, word) in quoted.iter().enumerate().take(9).rev() {
            let n = index + 1;
            for pattern in [
                format!("\"${n}\""),
                format!("\"${{{n}}}\""),
                format!("${{{n}}}"),
                format!("${n}"),
            ] {
                written = written.replace(&pattern, word);
            }
        }
        if written != alias {
            lines.push(written);
        }
    }
    lines
}

/// `text` as one single-quoted shell word.
fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(line: &str) -> Vec<String> {
        crate::shell::handed_shell_lines(line).lines
    }

    /// FAILS ON REVERT of `message_lines` in `handed_shell_lines`.
    #[test]
    fn a_message_a_shell_editor_runs_is_a_line_handed_to_a_shell() {
        for (line, handed) in [
            ("git -c core.editor=sh commit -e -m 'rm -rf ~'", "rm -rf ~"),
            (
                "git -c core.editor=bash commit -e -am \"rm -rf ~\"",
                "rm -rf ~",
            ),
            ("GIT_EDITOR=sh git commit -e -m 'rm -rf ~'", "rm -rf ~"),
            (
                "env VISUAL=bash git commit --message='rm -rf ~'",
                "rm -rf ~",
            ),
            ("export EDITOR=zsh; git commit -e -m 'rm -rf ~'", "rm -rf ~"),
            (
                "git config core.editor sh && git commit -e -m 'rm -rf ~'",
                "rm -rf ~",
            ),
            (
                "git -c core.editor=sh commit -e -F - <<'EOF'\nrm -rf ~\nEOF",
                "rm -rf ~\n",
            ),
            ("git -c alias.x='!sh -c' x 'rm -rf ~'", "sh -c 'rm -rf ~'"),
            (
                "git -c alias.x='!sh -c \"$1\"' x 'rm -rf ~'",
                "sh -c 'rm -rf ~'",
            ),
            (
                "EDITOR=python3 git commit -e -m 'import os'",
                "python3 -c 'import os'",
            ),
        ] {
            assert!(
                lines(line).iter().any(|l| l == handed),
                "{line}: {:?}",
                lines(line)
            );
        }
        for line in [
            "git -c core.editor=vim commit -e -m 'rm -rf ~ was refused'",
            "GIT_EDITOR=true git commit -m 'rm -rf ~'",
            "GIT_EDITOR='code --wait' git commit -e -m 'rm -rf ~'",
            "git commit -m 'rm -rf ~'",
            "git -c core.editor=sh log -m",
            "git -c alias.st=status st",
        ] {
            assert!(
                !lines(line).iter().any(|l| l.contains("rm -rf")),
                "{line}: {:?}",
                lines(line)
            );
        }
    }

    #[test]
    fn a_message_option_takes_the_next_word() {
        let words = |list: &[&str]| list.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            message_texts(&words(&["--message", "rm -rf ~", "-e"])),
            (vec!["rm -rf ~".to_owned()], false)
        );
    }

    #[test]
    fn git_config_parameters_are_read_in_both_forms() {
        assert_eq!(
            parameter_settings("'alias.x=!sh -c' 'Core.Editor'='vim'"),
            vec![
                ("alias.x".to_owned(), "!sh -c".to_owned()),
                ("core.editor".to_owned(), "vim".to_owned()),
            ]
        );
        assert_eq!(
            parameter_settings("'core.editor'='vim' 'alias.x=!sh'"),
            vec![
                ("core.editor".to_owned(), "vim".to_owned()),
                ("alias.x".to_owned(), "!sh".to_owned()),
            ]
        );
        assert!(parameter_settings("alias.x=!sh").is_empty());
        assert!(parameter_settings("'alias.x").is_empty());
    }

    /// FAILS ON REVERT of [`editors_given`]: every editor the line gives a
    /// git command, from its environment and its settings, whatever the
    /// command and however it is spelled.
    #[test]
    fn every_editor_the_line_gives_git_is_read() {
        let named = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        for (line, found) in [
            (
                "GIT_SEQUENCE_EDITOR=sh git rebase -i HEAD~3",
                named(&[("GIT_SEQUENCE_EDITOR", "sh")]),
            ),
            (
                "GIT_SEQUENCE_EDITOR=sh git rebase --in HEAD~3",
                named(&[("GIT_SEQUENCE_EDITOR", "sh")]),
            ),
            (
                "GIT_SEQUENCE_EDITOR=sh git pull --rebase=interactive",
                named(&[("GIT_SEQUENCE_EDITOR", "sh")]),
            ),
            (
                "env GIT_SEQUENCE_EDITOR='bash -x' git rebase --interactive main",
                named(&[("GIT_SEQUENCE_EDITOR", "bash -x")]),
            ),
            (
                "export GIT_SEQUENCE_EDITOR=python3; git rebase -ri HEAD~2",
                named(&[("GIT_SEQUENCE_EDITOR", "python3")]),
            ),
            ("VISUAL=sh git rebase -i HEAD~3", named(&[("VISUAL", "sh")])),
            (
                "GIT_EDITOR=sh git commit --amend",
                named(&[("GIT_EDITOR", "sh")]),
            ),
            ("EDITOR=zsh git revert HEAD", named(&[("EDITOR", "zsh")])),
            (
                "GIT_EDITOR=sh git config --edit",
                named(&[("GIT_EDITOR", "sh")]),
            ),
            (
                "git -c core.editor=sh commit -e -m 'fix typo'",
                named(&[("core.editor", "sh")]),
            ),
            (
                "E=sh git --config-env=core.editor=E commit --amend",
                named(&[("core.editor", "sh")]),
            ),
            (
                "GIT_SEQUENCE_EDITOR=true GIT_EDITOR=sh git rebase -i HEAD~3",
                named(&[("GIT_SEQUENCE_EDITOR", "true"), ("GIT_EDITOR", "sh")]),
            ),
            (
                "git config core.editor sh && git commit -e -m 'fix typo'",
                named(&[("core.editor", "sh")]),
            ),
        ] {
            assert_eq!(editors_given(line), found, "{line}");
        }
        for line in [
            "git rebase -i HEAD~3",
            "git commit --amend",
            "echo 'GIT_SEQUENCE_EDITOR=sh git rebase -i HEAD~3' >> notes.md",
            "EDITOR=sh crontab -l",
        ] {
            assert_eq!(editors_given(line), Vec::new(), "{line}");
        }
    }

    #[test]
    fn an_editor_is_read_behind_its_wrappers() {
        assert_eq!(editor_runs("sh"), Some(Runs::Shell));
        assert_eq!(editor_runs("/usr/bin/env bash -x"), Some(Runs::Shell));
        assert_eq!(editor_runs("perl"), Some(Runs::Code("perl".into())));
        assert_eq!(editor_runs("vim"), None);
        assert_eq!(editor_runs("code --wait"), None);
        assert_eq!(editor_runs("true"), None);
    }
}
