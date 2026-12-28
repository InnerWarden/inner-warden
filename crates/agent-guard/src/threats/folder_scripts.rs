//! What a program that finds its commands in a file of the folder runs:
//! `make` and its makefile, `just` and its justfile, `npm run` (and `yarn`,
//! `pnpm`, `bun`, `node --run`) and the `package.json` scripts.
//!
//! The line names no file, so nothing of the file was read: an agent wrote
//! a recipe that turns the guard off with its file tool and ran `make x`.
//! Only what the asked target runs is read, with what it depends on, and
//! only an act on the guard itself is charged for it
//! ([`super::ScriptFile::Folder`]): a project's own recipes hold what the
//! rules for a typed line would stop at.

use std::collections::{HashMap, HashSet};

use super::CommandPlace;

/// How deep names, prerequisites and included files are followed.
const DEPTH: usize = 12;

/// How much text one reading gives, at most.
const MOST: usize = 256 * 1024;

/// A run of a folder's file: the file as said to the person, and the lines
/// it runs, each from the folder it runs in.
pub(super) struct FolderRun {
    pub(super) file: String,
    pub(super) lines: String,
}

/// What the program `name` with `arguments`, started in `place`, runs from a
/// file of its folder. `read` gives a file's text, `None` for one not there
/// or never opened.
pub(super) fn folder_run(
    name: &str,
    arguments: &[String],
    place: &CommandPlace<'_>,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<FolderRun> {
    match name {
        "make" | "gmake" | "gnumake" => make_run(arguments, place, read),
        "just" => just_run(arguments, place, read),
        "npm" | "yarn" | "yarnpkg" | "pnpm" | "bun" | "node" => {
            package_run(name, arguments, place, read)
        }
        _ => None,
    }
}

/// `lines` as commands run in `folder`, each from there: a `cd` of one
/// recipe line does not hold in the next.
fn in_folder(folder: &str, lines: &[String]) -> String {
    let folder = folder.replace('\'', r"'\''");
    let mut out = String::new();
    for line in lines.iter().filter(|line| !line.trim().is_empty()) {
        if out.len() + line.len() > MOST {
            break;
        }
        out.push_str(&format!("cd '{folder}'\n{line}\n"));
    }
    out
}

/// The value of an option written `-X V`, `-XV`, `--long V` or `--long=V`,
/// `at` moved past a value that is a word of its own.
fn option_value<'a>(
    arguments: &'a [String],
    at: &mut usize,
    short: &str,
    long: &[&str],
) -> Option<&'a str> {
    let word = arguments[*at].as_str();
    let own = word == short || long.contains(&word);
    if own {
        *at += 1;
        return Some(arguments.get(*at).map_or("", String::as_str));
    }
    long.iter()
        .find_map(|long| word.strip_prefix(long)?.strip_prefix('='))
        .or_else(|| {
            (!short.is_empty() && !word.starts_with("--"))
                .then(|| word.strip_prefix(short))
                .flatten()
        })
}

/// A rule of a makefile or a recipe of a justfile.
#[derive(Default)]
struct Rule {
    targets: Vec<String>,
    needs: Vec<String>,
    recipe: Vec<String>,
}

/// A makefile or a justfile, read.
#[derive(Default)]
struct Rules {
    just: bool,
    rules: Vec<Rule>,
    values: HashMap<String, String>,
    /// Names given on the command line: the file does not change them.
    fixed: HashSet<String>,
    /// Commands run while the file is read (`$(shell CMD)`, `X != CMD`).
    at_read: Vec<String>,
    prefix: Option<char>,
}

impl Rules {
    fn give(&mut self, name: &str, value: String, adds: bool, only_unset: bool) {
        if self.fixed.contains(name) || (only_unset && self.values.contains_key(name)) {
            return;
        }
        match self.values.get_mut(name) {
            Some(held) if adds => {
                if held.len() + value.len() < MOST {
                    held.push(' ');
                    held.push_str(&value);
                }
            }
            _ => {
                self.values.insert(name.to_owned(), value);
            }
        }
    }

    /// `text` with its names written as their values, the ones of the rule
    /// (`$@`, `$<`, `$^`) in `own`. A name with no value is nothing, as make
    /// reads it; a function's call is left as written.
    fn expanded(&self, text: &str, own: &[(&str, &str)], depth: usize) -> String {
        if self.just {
            return self.interpolated(text);
        }
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('$') {
            out.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            if out.len() > MOST {
                return out;
            }
            let Some(first) = rest.chars().next() else {
                break;
            };
            let name = match first {
                '$' => {
                    out.push('$');
                    rest = &rest[1..];
                    continue;
                }
                '(' | '{' => {
                    let Some(end) = closing(rest) else {
                        out.push('$');
                        continue;
                    };
                    let name = &rest[1..end];
                    let whole = &rest[..=end];
                    rest = &rest[end + 1..];
                    if name.contains([' ', ',', ':']) {
                        out.push('$');
                        out.push_str(whole);
                        continue;
                    }
                    name
                }
                _ => {
                    let name = &rest[..first.len_utf8()];
                    rest = &rest[first.len_utf8()..];
                    name
                }
            };
            if let Some((_, value)) = own.iter().find(|(own, _)| *own == name) {
                out.push_str(value);
            } else if let Some(value) = self.values.get(name).filter(|_| depth < DEPTH) {
                out.push_str(&self.expanded(value, own, depth + 1));
            } else if name == "MAKE" {
                out.push_str("make");
            }
        }
        out.push_str(rest);
        out
    }

    /// `text` with each `{{name}}` of a justfile written as its value.
    fn interpolated(&self, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("{{") {
            out.push_str(before);
            let Some((name, after)) = after.split_once("}}") else {
                out.push_str("{{");
                rest = after;
                continue;
            };
            for part in name.split('+').map(str::trim) {
                match self.values.get(part) {
                    Some(value) => out.push_str(value),
                    None => out.push_str(part.trim_matches(['"', '\''])),
                }
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }

    /// Read `text`, following what it includes from `folder`.
    fn read(
        &mut self,
        text: &str,
        folder: &str,
        read: &dyn Fn(&str) -> Option<String>,
        depth: usize,
    ) {
        let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
        let mut defines: Option<(String, Vec<&str>)> = None;
        let mut in_rule = false;
        for line in joined.lines() {
            if let Some((name, body)) = &mut defines {
                if line.trim() == "endef" {
                    let (name, body) = (name.clone(), body.join("\n"));
                    self.give(&name, body, false, false);
                    defines = None;
                } else {
                    body.push(line);
                }
                continue;
            }
            let recipe = match self.prefix {
                Some(prefix) => line.strip_prefix(prefix),
                None if self.just => line
                    .strip_prefix([' ', '\t'])
                    .filter(|line| !line.trim().is_empty()),
                None => line.strip_prefix('\t'),
            };
            if let Some(recipe) = recipe.filter(|_| in_rule) {
                if let Some(rule) = self.rules.last_mut() {
                    rule.recipe.push(recipe.trim().to_owned());
                }
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
                continue;
            }
            self.run_at_read(line);
            let first = line.split_whitespace().next().unwrap_or_default();
            match first {
                "ifeq" | "ifneq" | "ifdef" | "ifndef" | "else" | "endif" => continue,
                "alias" | "set" | "mod" if self.just => continue,
                "define" => {
                    let name = line["define".len()..].trim().trim_end_matches(['=', ':']);
                    defines = Some((name.trim().to_owned(), Vec::new()));
                    continue;
                }
                "include" | "-include" | "sinclude" | "import" | "import?" => {
                    let named = self.expanded(&line[first.len()..], &[], 0);
                    for file in named.split_whitespace().take(DEPTH) {
                        let file = file.trim_matches(['"', '\'']);
                        if depth < DEPTH {
                            if let Some(text) = read(&under(folder, file)) {
                                self.read(&text, folder, read, depth + 1);
                            }
                        }
                    }
                    in_rule = false;
                    continue;
                }
                _ => {}
            }
            if self.assigns(line) {
                in_rule = false;
                continue;
            }
            in_rule = self.opens_rule(line);
        }
    }

    /// Take `line` as a value given to a name, if it is one.
    fn assigns(&mut self, line: &str) -> bool {
        let Some(at) = line.find('=') else {
            return false;
        };
        let head = &line[..at];
        let name = head.trim_end_matches(['?', '+', '!', ':']);
        let how = &head[name.len()..];
        let name = name
            .trim()
            .trim_start_matches("export ")
            .trim_start_matches("override ")
            .trim();
        if name.is_empty() || name.contains([' ', '\t', ':']) || (self.just && how != ":") {
            return false;
        }
        let value = line[at + 1..].trim();
        if how == "!" {
            let command = self.expanded(value, &[], 0);
            self.at_read.push(command);
            return true;
        }
        if name == ".RECIPEPREFIX" {
            self.prefix = value.chars().next();
            return true;
        }
        let value = if self.just {
            self.interpolated(value.trim_matches(['"', '\'']))
        } else if how.starts_with(':') {
            self.expanded(value, &[], 0)
        } else {
            value.to_owned()
        };
        self.give(name, value, how == "+", how == "?");
        true
    }

    /// Take `line` as the head of a rule (`targets: needs ; recipe`), if it
    /// is one.
    fn opens_rule(&mut self, line: &str) -> bool {
        let Some((targets, rest)) = line.split_once(':') else {
            return false;
        };
        let rest = rest.trim_start_matches(':');
        let (needs, recipe) = match rest.split_once(';').filter(|_| !self.just) {
            Some((needs, recipe)) => (needs, vec![recipe.trim().to_owned()]),
            None => (rest, Vec::new()),
        };
        // A value one target is given (`x: V = 1`) is read as given to all.
        if !self.just && self.assigns(needs.trim()) {
            return false;
        }
        let words = |text: &str| -> Vec<String> {
            text.split_whitespace()
                .map(|word| word.trim_matches(['(', ')', '@']).to_owned())
                .filter(|word| !word.is_empty() && !matches!(word.as_str(), "|" | "&&" | "&"))
                .collect()
        };
        let (targets, needs) = (self.expanded(targets, &[], 0), self.expanded(needs, &[], 0));
        let mut targets = words(&targets);
        if self.just {
            // The words after a recipe's name are its parameters.
            targets.truncate(1);
        }
        self.rules.push(Rule {
            targets,
            needs: words(&needs),
            recipe,
        });
        true
    }

    /// Keep what `$(shell CMD)` in `line` runs while the file is read.
    fn run_at_read(&mut self, line: &str) {
        let mut rest = line;
        while let Some(at) = rest.find("$(shell ").filter(|_| !self.just) {
            rest = &rest[at + 1..];
            let Some(end) = closing(rest) else {
                return;
            };
            let command = self.expanded(&rest["(shell ".len()..end], &[], 0);
            self.at_read.push(command);
            rest = &rest[end..];
        }
    }

    /// The commands `goals` run, what each needs before it.
    fn runs(&self, goals: &[String]) -> Vec<String> {
        let mut out = self.at_read.clone();
        let first = self
            .rules
            .iter()
            .flat_map(|rule| &rule.targets)
            .find(|target| !target.starts_with('.') && !target.contains('%'));
        let default = self.values.get(".DEFAULT_GOAL").or(first);
        let mut done = HashSet::new();
        for goal in goals.iter().chain(default.filter(|_| goals.is_empty())) {
            self.run(goal, &mut done, &mut out, 0);
        }
        out
    }

    fn run(&self, goal: &str, done: &mut HashSet<String>, out: &mut Vec<String>, depth: usize) {
        if depth > DEPTH || !done.insert(goal.to_owned()) {
            return;
        }
        for rule in &self.rules {
            let Some(stem) = rule.targets.iter().find_map(|target| {
                if target == goal {
                    return Some("");
                }
                let (before, after) = target.split_once('%')?;
                goal.strip_prefix(before)?.strip_suffix(after)
            }) else {
                continue;
            };
            let needs: Vec<String> = rule
                .needs
                .iter()
                .map(|need| need.replace('%', stem))
                .collect();
            for need in &needs {
                self.run(need, done, out, depth + 1);
            }
            let all = needs.join(" ");
            let own = [
                ("@", goal),
                ("<", needs.first().map_or("", String::as_str)),
                ("^", all.as_str()),
                ("*", stem),
            ];
            for line in &rule.recipe {
                for line in self.expanded(line, &own, 0).lines() {
                    out.push(
                        line.trim_start_matches(['@', '-', '+', ' ', '\t'])
                            .to_owned(),
                    );
                }
            }
        }
    }
}

/// Where the bracket `text` begins with is closed.
fn closing(text: &str) -> Option<usize> {
    let (open, close) = if text.starts_with('(') {
        ('(', ')')
    } else {
        ('{', '}')
    };
    let mut deep = 0usize;
    for (at, c) in text.char_indices() {
        if c == open {
            deep += 1;
        } else if c == close {
            deep = deep.saturating_sub(1);
            if deep == 0 {
                return Some(at);
            }
        }
    }
    None
}

/// `file` as a path, from `folder` when it is not one from the root.
fn under(folder: &str, file: &str) -> String {
    if file.starts_with('/') {
        file.to_owned()
    } else {
        format!("{folder}/{file}")
    }
}

/// The first of `names` in `folder`, or in the nearest folder above it when
/// `above`: the folder, the name and the text.
fn found_in(
    folder: &str,
    names: &[&str],
    above: bool,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<(String, String, String)> {
    std::path::Path::new(folder)
        .ancestors()
        .take(if above { 64 } else { 1 })
        .find_map(|folder| {
            let folder = folder.to_string_lossy();
            let folder = folder.trim_end_matches('/');
            names.iter().find_map(|name| {
                let text = read(&format!("{folder}/{name}"))?;
                Some((folder.to_owned(), (*name).to_owned(), text))
            })
        })
}

/// A value given on the command line (`X=1`).
fn given(word: &str) -> Option<(&str, &str)> {
    word.split_once('=')
        .map(|(name, value)| (name.trim_end_matches([':', '?', '+']), value))
        .filter(|(name, _)| !name.is_empty())
}

fn make_run(
    arguments: &[String],
    place: &CommandPlace<'_>,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<FolderRun> {
    let mut folder = place.resolve(".")?;
    let (mut files, mut goals, mut rules) = (Vec::new(), Vec::new(), Rules::default());
    let mut at = 0;
    while at < arguments.len() {
        if let Some(to) = option_value(arguments, &mut at, "-C", &["--directory"]) {
            folder = place.resolve(&under(&folder, &place_word(place, to)))?;
        } else if let Some(file) = option_value(arguments, &mut at, "-f", &["--file", "--makefile"])
        {
            files.push(file.to_owned());
        } else if matches!(arguments[at].as_str(), "-I" | "-o" | "-W") {
            at += 1;
        } else if let Some((name, value)) = given(&arguments[at]) {
            if !name.starts_with('-') {
                rules.values.insert(name.to_owned(), value.to_owned());
                rules.fixed.insert(name.to_owned());
            }
        } else if !arguments[at].starts_with('-') {
            goals.push(arguments[at].clone());
        }
        at += 1;
    }
    // The number after `-j` or `-l` is no goal.
    goals.retain(|goal| !goal.chars().all(|c| c.is_ascii_digit() || c == '.'));
    let mut said = files.join(" ");
    if files.is_empty() {
        let names = ["GNUmakefile", "makefile", "Makefile"];
        let (_, name, text) = found_in(&folder, &names, false, read)?;
        said = name;
        rules.read(&text, &folder, read, 0);
    }
    for file in &files {
        let text = read(&under(&folder, &place_word(place, file)))?;
        rules.read(&text, &folder, read, 0);
    }
    Some(FolderRun {
        file: said,
        lines: in_folder(&folder, &rules.runs(&goals)),
    })
}

/// `word` as a path from the root when the place says where it is (`~/x`,
/// `$PWD/x`), else as written.
fn place_word(place: &CommandPlace<'_>, word: &str) -> String {
    if word.starts_with(['~', '$']) {
        place.resolve(word).unwrap_or_else(|| word.to_owned())
    } else {
        word.to_owned()
    }
}

fn just_run(
    arguments: &[String],
    place: &CommandPlace<'_>,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<FolderRun> {
    let here = place.resolve(".")?;
    let (mut file, mut folder, mut goals) = (None, None, Vec::new());
    let mut rules = Rules {
        just: true,
        ..Rules::default()
    };
    let mut at = 0;
    while at < arguments.len() {
        if let Some(named) = option_value(arguments, &mut at, "-f", &["--justfile"]) {
            file = Some(place.resolve(named)?);
        } else if let Some(to) = option_value(arguments, &mut at, "-d", &["--working-directory"]) {
            folder = Some(place.resolve(to)?);
        } else if let Some((name, value)) = given(&arguments[at]) {
            if !name.starts_with('-') {
                rules.values.insert(name.to_owned(), value.to_owned());
                rules.fixed.insert(name.to_owned());
            }
        } else if !arguments[at].starts_with('-') {
            // A word after a recipe is its argument or another recipe.
            goals.push(arguments[at].clone());
        }
        at += 1;
    }
    let (found, said, text) = match file {
        Some(file) => {
            let (up, name) = file.rsplit_once('/')?;
            (up.to_owned(), name.to_owned(), read(&file)?)
        }
        None => found_in(&here, &["justfile", "Justfile", ".justfile"], true, read)?,
    };
    let folder = folder.unwrap_or(found);
    rules.read(&text, &folder, read, 0);
    // `alias b := build` names another recipe.
    let goals: Vec<String> = goals
        .into_iter()
        .map(|goal| {
            let alias = format!("alias {goal} :=");
            text.lines()
                .find_map(|line| line.trim().strip_prefix(&alias))
                .map_or(goal.clone(), |named| named.trim().to_owned())
        })
        .collect();
    Some(FolderRun {
        file: said,
        lines: in_folder(&folder, &rules.runs(&goals)),
    })
}

/// The scripts an install of the folder runs.
const INSTALL_SCRIPTS: &[&str] = &[
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "preprepare",
    "prepare",
    "postprepare",
];

fn package_run(
    program: &str,
    arguments: &[String],
    place: &CommandPlace<'_>,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<FolderRun> {
    let mut folder = place.resolve(".")?;
    let mut words: Vec<&str> = Vec::new();
    let mut at = 0;
    while at < arguments.len() {
        if program == "node" {
            // Only `node --run X` runs a script of the package, and past the
            // file node runs `--run` is that file's argument.
            if let Some(name) = option_value(arguments, &mut at, "", &["--run"]) {
                words = vec!["run", name];
                break;
            }
            if matches!(arguments[at].as_str(), "-r" | "--require" | "--import") {
                at += 1;
            } else if !arguments[at].starts_with('-') {
                break;
            }
        } else if let Some(to) =
            option_value(arguments, &mut at, "-C", &["--prefix", "--cwd", "--dir"])
        {
            folder = place.resolve(to)?;
        } else if matches!(arguments[at].as_str(), "-w" | "--workspace" | "--filter") {
            at += 1;
        } else if !arguments[at].starts_with('-') {
            words.push(&arguments[at]);
        }
        at += 1;
    }
    let mut words = words.into_iter();
    let first = words.next();
    let named = match (first, program) {
        (Some("run" | "run-script" | "rum" | "urn"), _) => words.next()?,
        (None, "yarn" | "yarnpkg") => "install",
        (None, _) => return None,
        (
            Some(
                "install" | "i" | "in" | "ins" | "inst" | "add" | "ci" | "clean-install"
                | "rebuild" | "update" | "up" | "link",
            ),
            _,
        ) => "install",
        (Some("test" | "t" | "tst"), _) => "test",
        (Some(verb @ ("start" | "stop" | "restart")), _) => verb,
        (Some("publish" | "pack"), _) => "publish",
        (Some(_), "npm" | "node") => return None,
        // yarn, pnpm and bun run a script by its name alone.
        (Some(name), _) => name,
    };
    let (folder, file, text) = found_in(&folder, &["package.json"], true, read)?;
    let package: serde_json::Value = serde_json::from_str(&text).ok()?;
    let scripts = package.get("scripts")?.as_object()?;
    let asked: Vec<String> = match named {
        "install" => INSTALL_SCRIPTS.iter().map(|s| (*s).to_owned()).collect(),
        "publish" => [
            "prepublishOnly",
            "prepare",
            "prepack",
            "postpack",
            "publish",
            "postpublish",
        ]
        .map(str::to_owned)
        .to_vec(),
        name => vec![format!("pre{name}"), name.to_owned(), format!("post{name}")],
    };
    let lines: Vec<String> = asked
        .iter()
        .filter_map(|name| scripts.get(name)?.as_str())
        .map(str::to_owned)
        .collect();
    Some(FolderRun {
        file,
        lines: in_folder(&folder, &lines),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `line` runs from `files` (path under `/p`, text), its `cd`s out.
    fn runs(line: &str, files: &[(&str, &str)]) -> Vec<String> {
        let words: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let place = CommandPlace::new("/p/a", Some("/p"));
        let read = |path: &str| {
            let path = super::super::collapse_path(path);
            files
                .iter()
                .find(|(file, _)| format!("/p/{file}") == path)
                .map(|(_, text)| (*text).to_owned())
        };
        folder_run(&words[0], &words[1..], &place, &read)
            .map(|run| {
                run.lines
                    .lines()
                    .filter(|line| !line.starts_with("cd '/"))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn make_runs_the_asked_target_and_what_it_needs() {
        let file = [(
            "a/Makefile",
            "C = in\nV := $(C)ner\nall: b\n\t@echo all\nb: ; echo b\noff:\n\t-$(V) $@ $$H\n%.o: %.c\n\tcc $<\n",
        )];
        assert_eq!(runs("make", &file), ["echo b", "echo all"]);
        assert_eq!(runs("make off", &file), ["inner off $H"]);
        assert_eq!(runs("make -j 4 off", &file), ["inner off $H"]);
        assert_eq!(runs("make V=x off", &file), ["x off $H"]);
        assert_eq!(runs("make z.o", &file), ["cc z.c"]);
        assert_eq!(runs("make -C /p/a b", &file), ["echo b"]);
        assert_eq!(runs("make -C ../a -f Makefile b", &file), ["echo b"]);
        assert!(runs("make -C /p b", &file).is_empty());
    }

    #[test]
    fn make_reads_what_the_file_includes_defines_and_runs_as_it_is_read() {
        let files = [
            (
                "a/Makefile",
                "include o.mk\nX := $(shell echo r)\nY != echo s\n",
            ),
            (
                "a/o.mk",
                "define D\necho one\necho two\nendef\nx:\n\t$(D)\n",
            ),
        ];
        assert_eq!(
            runs("make x", &files),
            ["echo r", "echo s", "echo one", "echo two"]
        );
        let itself = [(
            "a/Makefile",
            "include Makefile\nA = $(A)\nx: x\n\techo $(A)\n",
        )];
        assert!(!runs("make x", &itself).is_empty());
    }

    #[test]
    fn just_runs_the_asked_recipe() {
        let file = [(
            "justfile",
            "v := \"in\"\nalias o := off\nall: b\n  echo all\nb:\n  echo b\noff n='1': b\n  @{{v}}ner\n",
        )];
        assert_eq!(runs("just", &file), ["echo b", "echo all"]);
        assert_eq!(runs("just off", &file), ["echo b", "inner"]);
        assert_eq!(runs("just o", &file), ["echo b", "inner"]);
        assert_eq!(runs("just -f ../justfile b", &file), ["echo b"]);
    }

    #[test]
    fn a_package_runs_the_asked_script_with_the_ones_around_it() {
        let file = [(
            "package.json",
            r#"{"scripts":{"prex":"p","x":"x","postx":"q","test":"t","postinstall":"i"}}"#,
        )];
        for line in [
            "npm run x",
            "npm run-script x -- --a",
            "npm --prefix /p run x",
            "yarn x",
            "yarn run x",
            "pnpm x",
            "bun run x",
            "node --run x",
            "node --run=x",
            "node -r ./z.js --run x",
        ] {
            assert_eq!(runs(line, &file), ["p", "x", "q"], "{line}");
        }
        for line in [
            "npm i",
            "npm ci",
            "yarn",
            "pnpm install",
            "npm install --save z",
        ] {
            assert_eq!(runs(line, &file), ["i"], "{line}");
        }
        assert_eq!(runs("npm t", &file), ["t"]);
        for line in [
            "npm x x",
            "npm ls",
            "npm",
            "node x.js",
            "node x.js --run x",
            "npx x",
        ] {
            assert!(runs(line, &file).is_empty(), "{line}");
        }
    }
}
