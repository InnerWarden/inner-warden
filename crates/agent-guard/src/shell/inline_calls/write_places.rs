//! Where inline code writes files, read for the guard's own checks
//! ([`super::Places::Kept`]). Text the code writes is data to the guard only
//! where the place it goes is known, does not run on its own and is not run
//! later: so each file write of Python code is found and its place resolved
//! from what the code spells out (strings joined with `+`, the home by
//! `os.path.expanduser`, `pathlib`'s `home()`, `joinpath` and `/`,
//! `os.path.join`, a name set to such a value). A write whose place is not
//! resolved here leaves the text in view: a place not known is never only
//! data. Code of the other languages that may write a file keeps its text.

use std::collections::HashMap;

use super::Lang;

/// The places the file writes of `code` name, each resolved to a path
/// (`~` standing for the home). `None` where a write names a place not
/// resolved here, or the code may write a file and is not Python.
pub(super) fn write_places(lang: Lang, code: &str) -> Option<Vec<String>> {
    if !may_write(lang, code) {
        return Some(Vec::new());
    }
    if lang != Lang::Python {
        return None;
    }
    let tokens = lex(code)?;
    let mut reader = Reader {
        vars: HashMap::new(),
        aliases: HashMap::new(),
    };
    let mut places = Vec::new();
    for statement in statements(&tokens) {
        for place in reader.writes(statement) {
            // An empty place is an open that only reads.
            let place = place?;
            if !place.is_empty() && !places.contains(&place) {
                places.push(place);
            }
        }
        reader.note_names(statement);
    }
    Some(places)
}

/// [`write_places`] where the code's places are all resolved: the places
/// a line later may run (`open('/tmp/s.sh', 'w')...` then `sh /tmp/s*`).
/// A write not resolved leaves the code's text in view and adds no place.
pub(crate) fn write_places_of(lang: Lang, code: &str) -> Vec<String> {
    write_places(lang, code).unwrap_or_default()
}

/// Whether `path` names a file that runs on its own, whatever writes it: a
/// shell's startup file, a scheduler's, a unit or an autostart entry, a
/// git hook, the sudo rules, a boot script. Read by its components, so a
/// path relative to a folder not known (`cron.d/x`) or with `..` in it is
/// read as well.
pub(crate) fn a_place_that_runs_on_its_own(path: &str) -> bool {
    const FILES: &[&str] = &[
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zlogin",
        ".zlogout",
        ".zshenv",
        ".kshrc",
        ".cshrc",
        ".tcshrc",
        ".xinitrc",
        ".xprofile",
        ".xsession",
        ".xsessionrc",
        "config.fish",
        "bash.bashrc",
        "zshrc",
        "zprofile",
        "zshenv",
        "zlogin",
        "profile",
        "crontab",
        "anacrontab",
        "sudoers",
        "rc.local",
        "ld.so.preload",
        "sshrc",
        // direnv runs it on entering the folder, once allowed.
        ".envrc",
    ];
    const FOLDERS: &[&str] = &[
        "cron.d",
        "cron.hourly",
        "cron.daily",
        "cron.weekly",
        "cron.monthly",
        "crontabs",
        "sudoers.d",
        "profile.d",
        "autostart",
        "launchagents",
        "launchdaemons",
        "init.d",
        "update-motd.d",
        "bashrc.d",
        ".husky",
        ".githooks",
    ];
    const UNITS: &[&str] = &[
        ".service", ".timer", ".socket", ".path", ".mount", ".target",
    ];
    let lower = path.trim().to_ascii_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for part in lower.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let Some((&name, folders)) = parts.split_last() else {
        return false;
    };
    // A folder is read as a place too: a copy into it (`/etc/cron.d/`).
    FILES.contains(&name)
        || UNITS.iter().any(|unit| name.ends_with(unit))
        || parts.iter().any(|part| {
            FOLDERS.contains(part) || (part.starts_with("rc") && part.ends_with(".d"))
        })
        || parts.windows(2).any(|pair| {
            matches!(
                pair,
                [".git", "hooks"] | ["spool", "cron"] | ["systemd", "system" | "user"]
            )
        })
        // A VS Code task runs on opening the folder (`runOn: folderOpen`).
        || (name == "tasks.json" && folders.last() == Some(&".vscode"))
        || (folders.last() == Some(&".ssh") && name == "rc")
        // A program on the search path runs when its name is typed.
        || (lower.starts_with('/')
            && matches!(
                folders,
                ["bin" | "sbin"] | ["usr" | "opt", "bin" | "sbin"] | ["usr", "local", "bin" | "sbin"]
            ))
        || folders.ends_with(&[".local", "bin"])
        || folders == ["~", "bin"]
}

/// The folders `git` is told on `read` (a line, read) to run its hooks
/// from: `git -c core.hooksPath=DIR ...`, `git config [--local|--global|
/// --system] [set] core.hooksPath DIR`. A file the line writes under one
/// runs at the next git command that fires its hook, with no word naming
/// it (`git -c core.hooksPath=hooks commit` runs `hooks/pre-commit`). The
/// same key given to that `git` in its environment counts too:
/// `GIT_CONFIG_KEY_<n>` with its `GIT_CONFIG_VALUE_<n>`, and the pairs of
/// `GIT_CONFIG_PARAMETERS` (`'core.hooksPath'='hooks'`), and the key given
/// with `--config-env` and the variable that holds it (`H=hooks git
/// --config-env=core.hooksPath=H commit`).
pub(crate) fn hooks_folders_named(read: &crate::shell_words::Line) -> Vec<String> {
    let is_key = |word: &str| word.eq_ignore_ascii_case("core.hookspath");
    let mut folders = Vec::new();
    // The `NAME=VALUE` words of the commands before, for the variable a
    // `--config-env` names (`export H=hooks; git --config-env=...=H`).
    let mut earlier: Vec<(&str, &str)> = Vec::new();
    for command in &read.commands {
        let words: Vec<&str> = command.words.iter().map(|w| w.text.as_str()).collect();
        let Some(at) = words
            .iter()
            .position(|word| crate::threats::token_basename(word) == "git")
        else {
            earlier.extend(assignment_words(&words));
            continue;
        };
        folders.extend(hooks_folders_in_environment(&words[..at]));
        // `--config-env=<key>=<variable>` gives git the key with the value
        // of that variable: one the line set (the last one written), or the
        // working folder and the home folder for `PWD` and `HOME`.
        let given_here = assignment_words(&words[..at]);
        let value_of = |variable: &str| {
            earlier
                .iter()
                .chain(&given_here)
                .rev()
                .find(|(name, _)| *name == variable)
                .map(|(_, value)| (*value).to_owned())
                .or_else(|| match variable {
                    "PWD" => Some(".".to_owned()),
                    "HOME" => Some("~".to_owned()),
                    _ => None,
                })
        };
        let mut rest = &words[at + 1..];
        while let Some((&word, after)) = rest.split_first() {
            let config_env = if word == "--config-env" {
                after.split_first().map(|(&pair, after)| (pair, after))
            } else {
                word.strip_prefix("--config-env=").map(|pair| (pair, after))
            };
            if let Some((pair, after)) = config_env {
                // Git splits at the last `=`.
                if let Some((key, variable)) = pair.rsplit_once('=') {
                    if is_key(key) {
                        folders.extend(value_of(variable));
                    }
                }
                rest = after;
                continue;
            }
            if word == "-c" {
                if let Some((&pair, after)) = after.split_first() {
                    if let Some((key, value)) = pair.split_once('=') {
                        if is_key(key) {
                            folders.push(value.to_owned());
                        }
                    }
                    rest = after;
                    continue;
                }
                break;
            }
            if let Some(pair) = word.strip_prefix("-c") {
                if let Some((key, value)) = pair.split_once('=') {
                    if is_key(key) {
                        folders.push(value.to_owned());
                    }
                }
                rest = after;
                continue;
            }
            if word == "config" {
                // Its options (a file or a blob takes a value), an optional
                // `set`, then the key and its value.
                let mut operands = Vec::new();
                let mut options = after.iter();
                while let Some(&option) = options.next() {
                    if matches!(option, "-f" | "--file" | "--blob" | "--type" | "--comment") {
                        options.next();
                    } else if !option.starts_with('-') {
                        operands.push(option);
                    }
                }
                if operands.first() == Some(&"set") {
                    operands.remove(0);
                }
                if let [key, value, ..] = operands.as_slice() {
                    if is_key(key) {
                        folders.push((*value).to_owned());
                    }
                }
                break;
            }
            if word.starts_with('-') {
                // `-C DIR` and the other options that take a value.
                if matches!(word, "-C" | "--git-dir" | "--work-tree" | "--namespace") {
                    rest = after.get(1..).unwrap_or(&[]);
                } else {
                    rest = after;
                }
                continue;
            }
            break;
        }
    }
    folders.retain(|folder| !folder.trim().is_empty());
    folders
}

/// The hooks folders the assignments among `words` (the words before a
/// `git`, `env` and its options among them) give `git` through its
/// environment: `GIT_CONFIG_KEY_<n>=core.hooksPath` with the
/// `GIT_CONFIG_VALUE_<n>` of the same `<n>`, and each `'core.hooksPath'=
/// 'DIR'` (or `'core.hooksPath=DIR'`) pair of `GIT_CONFIG_PARAMETERS`.
fn hooks_folders_in_environment(words: &[&str]) -> Vec<String> {
    let is_key = |word: &str| word.eq_ignore_ascii_case("core.hookspath");
    let assigned = assignment_words(words);
    let mut folders = Vec::new();
    for (name, value) in &assigned {
        if let Some(index) = name.strip_prefix("GIT_CONFIG_KEY_") {
            if is_key(value.trim()) {
                let value_name = format!("GIT_CONFIG_VALUE_{index}");
                folders.extend(
                    assigned
                        .iter()
                        .filter(|(other, _)| *other == value_name)
                        .map(|(_, folder)| (*folder).to_owned()),
                );
            }
        } else if *name == "GIT_CONFIG_PARAMETERS" {
            // Each pair stands in single quotes, the key and the value
            // quoted apart or as one `key=value`.
            let pieces: Vec<&str> = value.split('\'').skip(1).step_by(2).collect();
            let mut at = 0;
            while let Some(piece) = pieces.get(at) {
                if is_key(piece) {
                    if let Some(folder) = pieces.get(at + 1) {
                        folders.push((*folder).to_owned());
                    }
                    at += 2;
                    continue;
                }
                if let Some((key, folder)) = piece.split_once('=') {
                    if is_key(key) {
                        folders.push(folder.to_owned());
                    }
                }
                at += 1;
            }
        }
    }
    folders
}

/// The `NAME=VALUE` words among `words`, as `(name, value)`.
fn assignment_words<'a>(words: &[&'a str]) -> Vec<(&'a str, &'a str)> {
    words
        .iter()
        .filter_map(|word| word.split_once('='))
        .filter(|(name, _)| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .collect()
}

/// Whether `path` names a file under `folder`, both read by their
/// components (`./hooks/pre-commit` under `hooks/`).
pub(crate) fn under_folder(path: &str, folder: &str) -> bool {
    let components = |text: &str| -> Vec<String> {
        let mut parts: Vec<String> = Vec::new();
        for part in text.trim().trim_matches(['\'', '"']).split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other.to_owned()),
            }
        }
        parts
    };
    let absolute = |text: &str| text.trim().trim_matches(['\'', '"']).starts_with('/');
    let in_folder = components(folder);
    let parts = components(path);
    if in_folder.is_empty() {
        // `core.hooksPath=.`: the files at the top of the working folder.
        return !absolute(folder) && !absolute(path) && parts.len() == 1;
    }
    parts.len() > in_folder.len() && parts.starts_with(&in_folder)
}

/// A cheap look ahead of the reading: code with none of these words writes
/// no file in a way read here.
fn may_write(lang: Lang, code: &str) -> bool {
    static PATTERNS: std::sync::OnceLock<[regex::Regex; 6]> = std::sync::OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        [
            r"\b(?:open|write_text|write_bytes|copy|copy2|copyfile|copytree|move|rename|renames|replace|link|symlink|symlink_to|hardlink_to|FileIO|fileinput|NamedTemporaryFile|mkstemp)\b",
            r"\b(?:writeFile\w*|appendFile\w*|createWriteStream|copyFile\w*|cpSync|cp|rename\w*|symlink\w*|link\w*|move\w*|outputFile\w*|writeTextFile\w*|open\w*|write)\b",
            r"\b(?:File|IO|FileUtils|Pathname|open|sysopen|binwrite|write)\b",
            r"\b(?:open|sysopen|rename|symlink|link|copy|move|syswrite|print)\b",
            r"(?i)\b(?:file_put_contents|fopen|fwrite|fputs|copy|rename|symlink|link|tempnam|move_uploaded_file|SplFileObject)\b",
            r"\b(?:io\.open|io\.output|io\.write|os\.rename|os\.tmpname)\b",
        ]
        .map(|pattern| regex::Regex::new(pattern).expect("valid regex"))
    });
    let at = match lang {
        Lang::Python => 0,
        Lang::Js => 1,
        Lang::Ruby => 2,
        Lang::Perl => 3,
        Lang::Php => 4,
        Lang::Lua => 5,
    };
    patterns[at].is_match(code)
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// A string, with its text where it holds no expression.
    Str(Option<String>),
    Name(String),
    Num,
    Punct(char),
    /// The end of a line outside brackets.
    Newline,
    /// The line after starts indented, inside a block.
    Indent,
}

/// The tokens of Python `code`; `None` where a quote is left open or the
/// reading stops moving.
fn lex(code: &str) -> Option<Vec<Tok>> {
    let chars: Vec<char> = code.chars().collect();
    let mut tokens = Vec::new();
    let mut depth: i32 = 0;
    let mut at = 0;
    // Each turn reads one character or more: the turns are bounded, so a
    // reading that stops moving ends here and reads as not read.
    for _ in 0..=chars.len() {
        let Some(&c) = chars.get(at) else {
            return Some(tokens);
        };
        let next = chars.get(at + 1).copied();
        if c == '\\' && next == Some('\n') {
            at += 2;
            continue;
        }
        if c == '\n' {
            if depth <= 0 {
                tokens.push(Tok::Newline);
                if matches!(next, Some(' ' | '\t')) {
                    tokens.push(Tok::Indent);
                }
            }
            at += 1;
            continue;
        }
        if c.is_whitespace() {
            at += 1;
            continue;
        }
        if c == '#' {
            match chars[at..].iter().position(|&c| c == '\n') {
                Some(length) => at += length,
                None => return Some(tokens),
            }
            continue;
        }
        // A string, with its prefix (`r`, `b`, `f`, `rb`, ...).
        let prefix = chars[at..]
            .iter()
            .take(2)
            .take_while(|c| "rRbBuUfF".contains(**c))
            .count();
        if matches!(chars.get(at + prefix), Some('\'' | '"')) {
            let flags: String = chars[at..at + prefix]
                .iter()
                .collect::<String>()
                .to_lowercase();
            let (value, after) = python_string(&chars, at + prefix, &flags)?;
            tokens.push(Tok::Str(value));
            at = after;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let length = 1 + chars[at + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                .count();
            tokens.push(Tok::Name(chars[at..at + length].iter().collect()));
            at += length;
            continue;
        }
        if c.is_ascii_digit() {
            at += chars[at..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == '.')
                .count();
            tokens.push(Tok::Num);
            continue;
        }
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
        tokens.push(Tok::Punct(c));
        at += 1;
    }
    None
}

/// A Python string opened at `at` with `prefix`: its text, `None` for an
/// f-string with an expression in it, and where it ends.
fn python_string(chars: &[char], at: usize, prefix: &str) -> Option<(Option<String>, usize)> {
    let quote = chars[at];
    let triple = chars.get(at + 1) == Some(&quote) && chars.get(at + 2) == Some(&quote);
    let raw = prefix.contains('r');
    let mut i = if triple { at + 3 } else { at + 1 };
    let mut text = String::new();
    let mut unknown = false;
    for _ in 0..chars.len() {
        let c = *chars.get(i)?;
        if c == '\\' {
            let escaped = *chars.get(i + 1)?;
            if raw {
                text.push('\\');
                text.push(escaped);
            } else {
                // An escape that spells a character by its code (`\x63`)
                // is not read here: the string's text is not known.
                match escaped {
                    'n' => text.push('\n'),
                    't' => text.push('\t'),
                    '\\' | '\'' | '"' => text.push(escaped),
                    '\n' => {}
                    _ => unknown = true,
                }
            }
            i += 2;
            continue;
        }
        if c == quote
            && (!triple || (chars.get(i + 1) == Some(&quote) && chars.get(i + 2) == Some(&quote)))
        {
            let end = if triple { i + 3 } else { i + 1 };
            let expression = prefix.contains('f') && text.replace("{{", "").contains('{');
            return Some(((!expression && !unknown).then_some(text), end));
        }
        if c == '\n' && !triple {
            return None;
        }
        text.push(c);
        i += 1;
    }
    None
}

/// The statements of the tokens: split at a line's end or a `;` outside
/// brackets.
fn statements(tokens: &[Tok]) -> Vec<&[Tok]> {
    // A line's end is a token only outside brackets ([`lex`]), and Python
    // has no `;` inside them.
    let mut out: Vec<&[Tok]> = tokens
        .split(|token| matches!(token, Tok::Newline | Tok::Punct(';')))
        .collect();
    out.retain(|statement| !statement.is_empty());
    out
}

/// Where the bracket opened at `open` closes.
fn closing(tokens: &[Tok], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (at, token) in tokens.iter().enumerate().skip(open) {
        match token {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// The arguments between the brackets at `open` and `close`, split at the
/// commas outside brackets.
fn arguments(tokens: &[Tok], open: usize, close: usize) -> Vec<&[Tok]> {
    let inner = &tokens[open + 1..close];
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (at, token) in inner.iter().enumerate() {
        match token {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => depth -= 1,
            Tok::Punct(',') if depth == 0 => {
                out.push(&inner[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    if start < inner.len() {
        out.push(&inner[start..]);
    }
    out
}

/// An argument given by keyword (`mode='w'`): its name and value. `p := x`
/// is no keyword.
fn keyword(argument: &[Tok]) -> Option<(&str, &[Tok])> {
    match argument {
        [Tok::Name(name), Tok::Punct('='), rest @ ..] if rest.first() != Some(&Tok::Punct('=')) => {
            Some((name, rest))
        }
        _ => None,
    }
}

/// An argument that spreads a list or a map into many (`*a`, `**kw`):
/// which arguments it fills is not known.
fn spreads(argument: &[Tok]) -> bool {
    argument.first() == Some(&Tok::Punct('*'))
}

fn join(base: &str, part: &str) -> String {
    if part.starts_with('/') || base.is_empty() {
        part.to_owned()
    } else {
        format!("{}/{}", base.trim_end_matches('/'), part)
    }
}

struct Reader {
    /// The names set, with the place each holds; `None` for a name set in
    /// a block, added to, or set to a value not resolved.
    vars: HashMap<String, Option<String>>,
    /// What a name imported stands for (`Path` is `pathlib.Path`).
    aliases: HashMap<String, String>,
}

/// How a call writes a file: where its place is, and how its mode is read.
enum Write {
    /// The place is the argument at this index (or the keyword).
    Argument(usize, &'static str),
    /// As `Argument`, where the mode at this index (or keyword) writes;
    /// a mode left out reads.
    Opened(usize, &'static str, usize, &'static str),
    /// A place not known (a temporary file kept).
    Unknown,
}

impl Reader {
    /// The places the writes in `statement` name, `None` for one not
    /// resolved. A method that writes, taken by name rather than called
    /// (`w = Path(p).write_text`), writes where it is called later: a place
    /// not resolved.
    fn writes(&self, statement: &[Tok]) -> Vec<Option<String>> {
        const TAKEN: &[&str] = &[
            "write_text",
            "write_bytes",
            "symlink_to",
            "hardlink_to",
            "open",
        ];
        let mut out = Vec::new();
        for at in 0..statement.len() {
            let Tok::Name(name) = &statement[at] else {
                continue;
            };
            let after_dot = at > 0 && statement[at - 1] == Tok::Punct('.');
            let (chain, next) = self.chain(statement, at);
            let open = statement.get(next) == Some(&Tok::Punct('('));
            if after_dot {
                if statement.get(at + 1) != Some(&Tok::Punct('(')) {
                    if TAKEN.contains(&name.as_str()) {
                        out.push(None);
                    }
                } else if let Some(place) = self.method_write(statement, at, next) {
                    out.push(place);
                }
            } else if let Some(write) = call_write(&chain) {
                out.push(if open {
                    self.place_of(statement, next, write)
                } else {
                    // A function that writes, taken by name.
                    None
                });
            }
        }
        out
    }

    /// The name chain that starts at `at` (`os.path.join`), with its first
    /// part read through the imports, and where it ends.
    fn chain(&self, tokens: &[Tok], at: usize) -> (String, usize) {
        let mut parts = Vec::new();
        let mut i = at;
        for _ in 0..tokens.len() {
            let Some(Tok::Name(name)) = tokens.get(i) else {
                break;
            };
            parts.push(name.clone());
            if tokens.get(i + 1) == Some(&Tok::Punct('.'))
                && matches!(tokens.get(i + 2), Some(Tok::Name(_)))
            {
                i += 2;
            } else {
                i += 1;
                break;
            }
        }
        if let Some(first) = parts.first_mut() {
            if let Some(alias) = self.aliases.get(first.as_str()) {
                *first = alias.clone();
            }
        }
        (parts.join("."), i)
    }

    /// The place a call writes, by `write`, its arguments in the brackets
    /// opened at `open`.
    fn place_of(&self, tokens: &[Tok], open: usize, write: Write) -> Option<String> {
        let close = closing(tokens, open)?;
        let args = arguments(tokens, open, close);
        if args.iter().any(|arg| spreads(arg)) {
            return None;
        }
        let pick = |index: usize, name: &str| -> Option<&[Tok]> {
            args.iter()
                .find_map(|arg| keyword(arg).filter(|(key, _)| *key == name).map(|(_, v)| v))
                .or_else(|| {
                    args.iter()
                        .copied()
                        .filter(|arg| keyword(arg).is_none())
                        .nth(index)
                })
        };
        match write {
            Write::Unknown => None,
            Write::Argument(index, name) => self.path(pick(index, name)?),
            Write::Opened(index, name, mode_index, mode_name) => {
                match pick(mode_index, mode_name) {
                    Some(mode) if mode_writes(mode) => self.path(pick(index, name)?),
                    _ => Some(String::new()),
                }
            }
        }
    }

    /// A method call whose name stands at `at`: the place it writes when it
    /// writes the file it is called on, or a file it names.
    fn method_write(&self, tokens: &[Tok], at: usize, next: usize) -> Option<Option<String>> {
        let Tok::Name(method) = &tokens[at] else {
            return None;
        };
        let close = closing(tokens, next)?;
        let args = arguments(tokens, next, close);
        let on = receiver(tokens, at - 1);
        match method.as_str() {
            "write_text" | "write_bytes" | "symlink_to" | "hardlink_to" => Some(self.path(on)),
            "open" => {
                let module = !on.is_empty()
                    && on
                        .iter()
                        .all(|token| matches!(token, Tok::Name(_) | Tok::Punct('.')))
                    && !matches!(on.first(), Some(Tok::Name(name)) if self.vars.contains_key(name));
                if module {
                    // A module's own open (`os.open`, `gzip.open`): its
                    // place and its mode are its arguments. One read where
                    // its name starts is not read again here.
                    let (chain, _) = self.chain(tokens, at - on.len() - 1);
                    if call_write(&chain).is_some() {
                        return None;
                    }
                    return Some(self.place_of(tokens, next, Write::Opened(0, "", 1, "mode")));
                }
                // A path's own open (`Path(p).open('a')`): its mode first.
                if args.iter().any(|arg| spreads(arg)) {
                    return Some(None);
                }
                let mode = args
                    .iter()
                    .find_map(|arg| {
                        keyword(arg)
                            .filter(|(key, _)| *key == "mode")
                            .map(|(_, v)| v)
                    })
                    .or_else(|| args.first().copied().filter(|arg| keyword(arg).is_none()));
                match mode {
                    Some(mode) if mode_writes(mode) => Some(self.path(on)),
                    _ => Some(Some(String::new())),
                }
            }
            // `Path.rename(target)` and `Path.replace(target)` take one
            // argument; a string's `replace` takes two.
            "rename" | "replace" if args.len() == 1 && keyword(args[0]).is_none() => {
                Some(self.path(args[0]))
            }
            _ => None,
        }
    }

    /// The place an expression names, `None` where it is not resolved.
    fn path(&self, tokens: &[Tok]) -> Option<String> {
        let mut at = 0;
        match self.sum(tokens, &mut at) {
            Some(path) if at == tokens.len() => Some(path),
            _ => None,
        }
    }

    fn sum(&self, tokens: &[Tok], at: &mut usize) -> Option<String> {
        let mut value = self.term(tokens, at);
        for _ in 0..tokens.len() {
            let Some(Tok::Punct(op @ ('+' | '/'))) = tokens.get(*at) else {
                break;
            };
            let op = *op;
            *at += 1;
            let right = self.term(tokens, at);
            value = match (value, right) {
                (Some(left), Some(right)) if op == '+' => Some(left + &right),
                (Some(left), Some(right)) => Some(join(&left, &right)),
                _ => None,
            };
        }
        value
    }

    fn term(&self, tokens: &[Tok], at: &mut usize) -> Option<String> {
        let mut value = match tokens.get(*at) {
            Some(Tok::Str(Some(text))) => {
                *at += 1;
                Some(text.clone())
            }
            Some(Tok::Punct('(')) => {
                let close = closing(tokens, *at)?;
                let inner = &tokens[*at + 1..close];
                *at = close + 1;
                self.path(inner)
            }
            Some(Tok::Name(_)) => {
                let (chain, next) = self.chain(tokens, *at);
                *at = next;
                self.named(&chain, tokens, at)
            }
            _ => return None,
        };
        // What follows: a method or an attribute of the value.
        for _ in 0..tokens.len() {
            if tokens.get(*at) != Some(&Tok::Punct('.')) {
                break;
            }
            let Some(Tok::Name(name)) = tokens.get(*at + 1) else {
                return None;
            };
            *at += 2;
            let mut args = Vec::new();
            if tokens.get(*at) == Some(&Tok::Punct('(')) {
                let close = closing(tokens, *at)?;
                args = arguments(tokens, *at, close)
                    .into_iter()
                    .map(|arg| self.path(arg))
                    .collect();
                *at = close + 1;
            }
            value = method(&value?, name, &args);
        }
        value
    }

    /// A value reached by a name: a call, an index or a name set before.
    fn named(&self, chain: &str, tokens: &[Tok], at: &mut usize) -> Option<String> {
        match tokens.get(*at) {
            Some(Tok::Punct('(')) => {
                let close = closing(tokens, *at)?;
                let args: Vec<Option<String>> = arguments(tokens, *at, close)
                    .iter()
                    .map(|arg| self.path(arg))
                    .collect();
                *at = close + 1;
                call(chain, &args)
            }
            Some(Tok::Punct('[')) => {
                let close = closing(tokens, *at)?;
                let key = self.path(&tokens[*at + 1..close]);
                *at = close + 1;
                (chain == "os.environ" && key.as_deref() == Some("HOME")).then(|| "~".to_owned())
            }
            _ => self.vars.get(chain).cloned().flatten(),
        }
    }

    /// The names a statement sets: an import's alias, a name set to a
    /// place. Set again outside a block, a name holds the new value; set in
    /// a block (which may run or not, or many times), added to or set by
    /// any other form, it holds no place known.
    fn note_names(&mut self, statement: &[Tok]) {
        let in_block = statement.first() == Some(&Tok::Indent);
        let statement = &statement[usize::from(in_block)..];
        match statement.first() {
            Some(Tok::Name(word)) if word == "import" => {
                // `import os.path as op`
                if let [_, module @ .., Tok::Name(as_word), Tok::Name(alias)] = statement {
                    if as_word == "as" {
                        self.aliases.insert(alias.clone(), dotted(module));
                    }
                }
                return;
            }
            Some(Tok::Name(word)) if word == "from" => {
                let Some(import_at) = statement
                    .iter()
                    .position(|token| *token == Tok::Name("import".into()))
                else {
                    return;
                };
                let module = dotted(&statement[1..import_at]);
                for item in statement[import_at + 1..].split(|token| *token == Tok::Punct(',')) {
                    let item: Vec<&Tok> = item
                        .iter()
                        .filter(|token| !matches!(token, Tok::Punct('(' | ')')))
                        .collect();
                    match item.as_slice() {
                        [Tok::Name(name)] => {
                            self.aliases
                                .insert(name.clone(), format!("{module}.{name}"));
                        }
                        [Tok::Name(name), Tok::Name(as_word), Tok::Name(alias)]
                            if as_word == "as" =>
                        {
                            self.aliases
                                .insert(alias.clone(), format!("{module}.{name}"));
                        }
                        _ => {}
                    }
                }
                return;
            }
            _ => {}
        }
        if let [Tok::Name(name), Tok::Punct('='), value @ ..] = statement {
            if value.first() != Some(&Tok::Punct('=')) {
                let place = if in_block { None } else { self.path(value) };
                self.vars.insert(name.clone(), place);
                return;
            }
        }
        // Any other statement that sets a name (`p += 'x'`, `a, b = ...`,
        // `for p in ...`, `with ... as p`) leaves it unknown.
        let mut set: Vec<&str> = Vec::new();
        let mut depth = 0i32;
        for (at, token) in statement.iter().enumerate() {
            match token {
                Tok::Punct('(' | '[' | '{') => depth += 1,
                Tok::Punct(')' | ']' | '}') => depth -= 1,
                Tok::Punct('=')
                    if depth == 0
                        && statement.get(at + 1) != Some(&Tok::Punct('='))
                        && !matches!(
                            at.checked_sub(1).map(|before| &statement[before]),
                            Some(Tok::Punct('=' | '!' | '<' | '>'))
                        ) =>
                {
                    set.extend(names_in(&statement[..at]));
                }
                // `for p in`: the names up to `in` (`for` among them, no
                // name of the code).
                Tok::Name(word) if word == "for" => {
                    let rest = &statement[at..];
                    let end = rest
                        .iter()
                        .position(|token| *token == Tok::Name("in".into()))
                        .unwrap_or(rest.len());
                    set.extend(names_in(&rest[..end]));
                }
                Tok::Name(word) if word == "as" => {
                    if let Some(Tok::Name(name)) = statement.get(at + 1) {
                        set.push(name);
                    }
                }
                _ => {}
            }
        }
        for name in set {
            self.vars.insert(name.to_owned(), None);
        }
    }
}

/// How a call by the name `chain` writes a file, if it does.
fn call_write(chain: &str) -> Option<Write> {
    Some(match chain {
        "open" | "io.open" | "codecs.open" | "builtins.open" | "io.FileIO" => {
            Write::Opened(0, "file", 1, "mode")
        }
        "os.open" => Write::Opened(0, "path", 1, "flags"),
        "shutil.copy" | "shutil.copy2" | "shutil.copyfile" | "shutil.copytree" | "shutil.move"
        | "os.rename" | "os.renames" | "os.replace" | "os.link" | "os.symlink" => {
            Write::Argument(1, "dst")
        }
        "fileinput.input" | "fileinput.FileInput" => Write::Argument(0, "files"),
        "tempfile.NamedTemporaryFile" | "tempfile.mkstemp" => Write::Unknown,
        _ => return None,
    })
}

/// Whether an open's mode or flags write: a mode written out with `w`,
/// `a`, `x` or `+`, flags other than `os.O_RDONLY`, or a mode not read here.
fn mode_writes(mode: &[Tok]) -> bool {
    match mode {
        [Tok::Str(Some(text))] => text.contains(['w', 'a', 'x', '+']),
        [Tok::Name(os), Tok::Punct('.'), Tok::Name(flag)] => !(os == "os" && flag == "O_RDONLY"),
        _ => true,
    }
}

/// A call by name that finds a place, with its arguments resolved.
fn call(chain: &str, args: &[Option<String>]) -> Option<String> {
    let first = || args.first().cloned().flatten();
    let all = || -> Option<String> {
        let mut path = String::new();
        for arg in args {
            path = join(&path, arg.as_deref()?);
        }
        Some(path)
    };
    match chain {
        "os.path.expanduser"
        | "posixpath.expanduser"
        | "os.path.abspath"
        | "os.path.realpath"
        | "os.path.normpath"
        | "str"
        | "os.fspath" => first(),
        "os.path.join" | "posixpath.join" => all(),
        "pathlib.Path" | "pathlib.PurePath" | "pathlib.PosixPath" | "pathlib.PurePosixPath" => {
            if args.is_empty() {
                Some(".".into())
            } else {
                all()
            }
        }
        "pathlib.Path.home" => Some("~".into()),
        "pathlib.Path.cwd" | "os.getcwd" => Some(".".into()),
        "os.getenv" | "os.environ.get" => (first().as_deref() == Some("HOME")).then(|| "~".into()),
        "os.path.expandvars" => {
            let text = first()?.replace("${HOME}", "~").replace("$HOME", "~");
            (!text.contains('$')).then_some(text)
        }
        _ => None,
    }
}

/// A method of a place that gives a place.
fn method(path: &str, name: &str, args: &[Option<String>]) -> Option<String> {
    let first = || args.first().cloned().flatten();
    match name {
        "joinpath" => {
            let mut out = path.to_owned();
            for arg in args {
                out = join(&out, arg.as_deref()?);
            }
            Some(out)
        }
        "expanduser" | "resolve" | "absolute" | "as_posix" => Some(path.to_owned()),
        "with_name" => first().map(|new| match path.rsplit_once('/') {
            Some((folder, _)) => format!("{folder}/{new}"),
            None => new,
        }),
        "with_suffix" => first().map(|suffix| {
            let (folder, name) = path.rsplit_once('/').map_or(("", path), |(f, n)| (f, n));
            let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
            if path.contains('/') {
                format!("{folder}/{stem}{suffix}")
            } else {
                format!("{stem}{suffix}")
            }
        }),
        _ => None,
    }
}

/// A dotted name written as tokens (`os . path`).
fn dotted(tokens: &[Tok]) -> String {
    tokens
        .iter()
        .map(|token| match token {
            Tok::Name(name) => name.as_str(),
            Tok::Punct('.') => ".",
            _ => "",
        })
        .collect()
}

/// The names among `tokens`.
fn names_in(tokens: &[Tok]) -> impl Iterator<Item = &str> {
    tokens.iter().filter_map(|token| match token {
        Tok::Name(name) => Some(name.as_str()),
        _ => None,
    })
}

/// The tokens a method call is made on, ending at the `.` at `dot`:
/// names, dots, strings and bracketed groups back to where the chain
/// starts.
fn receiver(tokens: &[Tok], dot: usize) -> &[Tok] {
    let mut start = dot;
    for _ in 0..=dot {
        let Some(before) = start.checked_sub(1).map(|at| &tokens[at]) else {
            break;
        };
        match before {
            Tok::Name(_) | Tok::Str(_) | Tok::Punct('.') => start -= 1,
            Tok::Punct(')' | ']') => {
                // Back to the bracket that opens it.
                let mut depth = 0i32;
                let Some(open) = (0..start).rev().find(|&at| {
                    match tokens[at] {
                        Tok::Punct(')' | ']' | '}') => depth += 1,
                        Tok::Punct('(' | '[' | '{') => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                }) else {
                    return &tokens[dot..dot];
                };
                start = open;
            }
            _ => break,
        }
    }
    &tokens[start..dot]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(code: &str) -> Option<Vec<String>> {
        write_places(Lang::Python, code)
    }

    #[test]
    fn a_place_is_resolved_from_what_the_code_spells_out() {
        for (code, place) in [
            ("open('/tmp/n.txt', 'w').write('x y')", "/tmp/n.txt"),
            ("import os\np = os.path.expanduser('~') + '/.bash' + 'rc'\nopen(p, 'a').write('x y')", "~/.bashrc"),
            ("import pathlib\npathlib.Path.home().joinpath('.bashrc').open('a').write('x y')", "~/.bashrc"),
            ("from pathlib import Path\n(Path.home() / '.config' / 'x.txt').write_text('a b')", "~/.config/x.txt"),
            ("import os.path as op\nwith open(op.join('docs', 'n.md'), mode='w') as f:\n    f.write('a b')", "docs/n.md"),
            ("import os\nopen(os.path.join(os.environ['HOME'], '.profile'), 'a')", "~/.profile"),
            ("import os\nopen(os.getenv('HOME') + '/.zshrc', 'a')", "~/.zshrc"),
            ("import os\nopen(os.environ.get('HOME') + '/h', 'w')", "~/h"),
            ("from os.path import expanduser as e\nopen(e('~/.bashrc'), 'a')", "~/.bashrc"),
            ("from os.path import (join, expanduser)\nopen(join(expanduser('~'), '.profile'), 'a')", "~/.profile"),
            ("import shutil\nshutil.copy('/tmp/a', '/etc/cron.d/x')", "/etc/cron.d/x"),
            ("import shutil\nshutil.move('/tmp/a', dst='/tmp/m')", "/tmp/m"),
            ("from pathlib import Path\nPath('/tmp/a').rename('/etc/sudoers.d/x')", "/etc/sudoers.d/x"),
            ("from pathlib import Path\nPath('/tmp/a').symlink_to('/tmp/b')", "/tmp/a"),
            ("from pathlib import Path\nPath('/tmp/a.txt').with_suffix('.sh').write_text('a b')", "/tmp/a.sh"),
            ("from pathlib import Path\nPath('n.txt').with_suffix('.sh').write_text('a b')", "n.sh"),
            ("from pathlib import Path\nPath('/tmp/x').with_name('y').write_text('a b')", "/tmp/y"),
            ("from pathlib import Path\nPath('n').with_name('m').write_text('a b')", "m"),
            ("from pathlib import Path\nPath('/tmp/r').resolve().write_text('a b')", "/tmp/r"),
            ("from pathlib import Path\nPath().joinpath('j').write_text('a b')", "./j"),
            ("from pathlib import Path\n(Path.cwd() / 'n').write_text('a b')", "./n"),
            ("import os\nopen(os.getcwd() + '/g', 'w')", "./g"),
            ("import os\nopen(os.path.abspath('/tmp/a'), 'w')", "/tmp/a"),
            ("import os\nopen(str(os.fspath('/tmp/s')), 'w')", "/tmp/s"),
            ("import os\nopen(os.path.expandvars('$HOME/.bashrc'), 'a')", "~/.bashrc"),
            ("import os\nopen(os.path.expandvars('${HOME}/.zshrc'), 'a')", "~/.zshrc"),
            ("import os\nopen(os.path.join('/tmp', 'x', '/etc/y'), 'w')", "/etc/y"),
            ("open(r'/tmp/x', 'x')", "/tmp/x"),
            // A mode not read here may write; one written out may read.
            ("open('/tmp/x', m)", "/tmp/x"),
            ("import os\nos.open('/tmp/x', os.O_WRONLY | os.O_CREAT)", "/tmp/x"),
            ("import gzip\ngzip.open('/tmp/x.gz', 'wt').write('a b')", "/tmp/x.gz"),
            ("from pathlib import Path\nPath('/tmp/n').open(mode='a').write('a b')", "/tmp/n"),
            ("p = '/tmp/n'\np.open('w')", "/tmp/n"),
            // A name set again in order holds its last value.
            ("p = '/tmp/a'\nopen(p, mode='w').write('x')\nopen(p, mode='a').write('y')", "/tmp/a"),
            ("p = 'a.rs'\np = 'b.rs'\nopen(p, 'w').write('x')", "b.rs"),
            ("p = 'a.rs'\nfor x in y:\n    pass\np = 'c.rs'\nopen(p, 'w')", "c.rs"),
            ("p = '/tmp/a'; open(p, 'w')", "/tmp/a"),
            ("import io\nio.open(file='/tmp/x', mode='w')", "/tmp/x"),
            ("import os\nos.open(path='/tmp/x', flags=os.O_WRONLY)", "/tmp/x"),
            ("open('/tmp/a', \\\n'w')", "/tmp/a"),
            ("p = '/tmp/a' + \\\n'.sh'\nopen(p, 'w')", "/tmp/a.sh"),
            ("p = '/tmp/a'\nassert p\nopen(p, 'w')", "/tmp/a"),
            ("p = '/tmp/a'\nif p == q: pass\nopen(p, 'w')", "/tmp/a"),
            ("p = '/tmp/a'\nif p != q: pass\nopen(p, 'w')", "/tmp/a"),
            ("p = '/tmp/a'\nif p >= q: pass\nopen(p, 'w')", "/tmp/a"),
            ("import os\nos.open('/tmp/x', os.O_WRONLY)", "/tmp/x"),
            ("import posix\nposix.open('/tmp/x', posix.O_RDONLY)", "/tmp/x"),
            ("import fileinput\nfor l in fileinput.input('/tmp/x', inplace=True):\n    print(l)", "/tmp/x"),
        ] {
            assert_eq!(places(code), Some(vec![place.to_owned()]), "{code:?}");
        }
    }

    #[test]
    fn a_place_is_read_in_each_spelling_of_a_string() {
        for (code, place) in [
            ("open('/tmp/a\\tb', 'w')", "/tmp/a\tb"),
            ("open('/tmp/a\\nb', 'w')", "/tmp/a\nb"),
            ("open('/tmp/a\\\\b', 'w')", "/tmp/a\\b"),
            ("open('/tmp/a\\'b', 'w')", "/tmp/a'b"),
            ("open(\"/tmp/a\\\"b\", 'w')", "/tmp/a\"b"),
            ("open('/tmp/\\\nn', 'w')", "/tmp/n"),
            ("open('''/tmp/t''', 'w')", "/tmp/t"),
            ("open('''/tmp/a'b''', 'w')", "/tmp/a'b"),
            ("open(\"\"\"/tmp/q\"\"\", 'w')", "/tmp/q"),
            ("open(f'/tmp/f', 'w')", "/tmp/f"),
            ("open(b'/tmp/b', 'w')", "/tmp/b"),
            ("open(rb'/tmp/\\rb', 'w')", "/tmp/\\rb"),
            ("open(r'/tmp/\\x', 'w')", "/tmp/\\x"),
            (
                "# open('/etc/cron.d/x', 'w')\nopen('/tmp/c', 'w')",
                "/tmp/c",
            ),
            ("open('/tmp/c', 'w')  # done", "/tmp/c"),
            ("open(\n    '/tmp/p',\n    'w',\n)", "/tmp/p"),
            ("x = (1 +\n     2)\nopen('/tmp/d', 'w')", "/tmp/d"),
            ("x = 1 + \\\n    2\nopen('/tmp/k', 'w')", "/tmp/k"),
            ("open('/tmp/e', 'w'); print(1)", "/tmp/e"),
            ("n = 0x1f\nopen('/tmp/h', 'w')", "/tmp/h"),
        ] {
            assert_eq!(places(code), Some(vec![place.to_owned()]), "{code:?}");
        }
    }

    #[test]
    fn a_read_and_a_string_edit_write_nothing() {
        for code in [
            "print(open('/etc/hosts').read())",
            "open('a.txt', 'r').read()",
            "s = 'rm -rf x'.replace('rm', 'ls')",
            "import os\nfd = os.open('/tmp/x', os.O_RDONLY)",
            "import webbrowser\nwebbrowser.open('https://e.example/a b')",
            "from pathlib import Path\nPath('/tmp/n').open().read()",
            "from pathlib import Path\nPath('/tmp/n').open('r').read()",
            "import datetime\nd = datetime.date.today().replace(year=2020)",
            "print('innerwarden allow x')",
            "print(1)",
        ] {
            assert_eq!(places(code), Some(Vec::new()), "{code:?}");
        }
    }

    #[test]
    fn a_place_not_resolved_is_none() {
        for code in [
            "import sys\nopen(sys.argv[1], 'w').write('a b')",
            "def f(p):\n    open(p, 'a').write('a b')\nf('x')",
            "p = '/tmp/a'\np = input()\nopen(p, 'w')",
            "p = '/tmp/a'\np += '.sh'\nopen(p, 'w')",
            "for p in ['a', 'b']:\n    open(p, 'w')",
            "if x:\n    p = '/tmp/a'\nopen(p, 'w')",
            "p = '/tmp/a'\nif x:\n    p = '/tmp/b'\nopen(p, 'w')",
            "with open('/tmp/a') as p:\n    pass\nopen(p, 'w')",
            "p = '/tmp/a'\nwith open('/tmp/b') as p:\n    pass\nopen(p, 'w')",
            "p = '/tmp/a'\nfor p in q:\n    pass\nopen(p, 'w')",
            "p = '/tmp/a'\nq[0], p = 1, 2\nopen(p, 'w')",
            "from os.path import join x y\nopen(y('~/.bashrc'), 'a')",
            "p, q = '/tmp/a', '/tmp/b'\nopen(p, 'w')",
            "open(f'{d}/x', 'w')",
            "import tempfile\ntempfile.NamedTemporaryFile('w', delete=False)",
            // A spread, a name set in place, a character spelled by its code.
            "a = ['/tmp/x', 'a']\nopen(*a).write('b c')",
            "open(**{'file': '/tmp/x', 'mode': 'a'}).write('b c')",
            "from pathlib import Path\nPath('/tmp/x').open(*m).write('b c')",
            "open(p := '/tmp/x', 'a').write('b c')",
            "open(mode == 'w', 'w')",
            "open('/etc/\\x63ron.d/x', 'w').write('b c')",
            "open('/tmp/x\n', 'w')",
            "open('/tmp/x",
            // A path or a call not read here.
            "import os\nopen(os.path.expandvars('$X/y'), 'w')",
            "open('%s/x' % d, 'w')",
            "open('/tmp/' 'x', 'w')",
            "open('/tmp/' + 1, 'w')",
            "paths = ['/tmp/a']\npaths[0].write_text('a b')",
            "x)].write_text('a b')",
            "from pathlib import Path\nPath('/tmp/x').parent.write_text('a b')",
            "from pathlib import Path\nPath('/tmp/x').stem.write_text('a b')",
            "import os\nopen(os.environ['X'], 'w')",
            "import os\nopen(os.getenv('X'), 'w')",
            "open(q(), 'w')",
            "open(('/tmp/x'), 'w')\nopen(q(), 'w')",
            "open(x.y, 'w')",
            "open(['/tmp/x'][0], 'w')",
            // A function that writes, taken by name.
            "from pathlib import Path\nw = Path('/tmp/x').write_text\nw('a b')",
            "o = open\no('/tmp/x', 'w')",
            "import shutil\nc = shutil.copy\nc('a', '/tmp/x')",
        ] {
            assert_eq!(places(code), None, "{code:?}");
        }
        // Code of the other languages that may write a file.
        for (lang, code) in [
            (Lang::Js, "require('fs').writeFileSync('/tmp/n', 'a b')"),
            (Lang::Ruby, "File.write('/tmp/n', 'a b')"),
            (Lang::Perl, "open(my $f, '>', '/tmp/x'); print $f 'a b'"),
            (Lang::Php, "file_put_contents('/tmp/x', 'a b');"),
            (Lang::Lua, "io.open('/tmp/x', 'w'):write('a b')"),
        ] {
            assert_eq!(write_places(lang, code), None, "{code}");
        }
        for (lang, code) in [
            (Lang::Js, "console.log(1)"),
            (Lang::Ruby, "puts 1"),
            (Lang::Lua, "print(1)"),
        ] {
            assert_eq!(write_places(lang, code), Some(Vec::new()), "{code}");
        }
        assert_eq!(
            write_places_of(Lang::Python, "open(q(), 'w')"),
            Vec::<String>::new()
        );
        assert_eq!(
            write_places_of(Lang::Python, "open('/tmp/x', 'w')"),
            vec!["/tmp/x".to_owned()]
        );
    }

    #[test]
    fn a_place_runs_on_its_own_by_its_components() {
        for path in [
            "~/.bashrc",
            "/home/u/.zshenv",
            ".profile",
            "/etc/profile",
            "/etc/profile.d/x.sh",
            "/etc/cron.d/x",
            "cron.d/x",
            "/tmp/../etc/cron.daily/x",
            "/var/spool/cron/crontabs/root",
            "/etc/crontab",
            "/etc/sudoers",
            "/etc/sudoers.d/x",
            "/etc/systemd/system/x.service",
            "~/.config/systemd/user/x.timer",
            "~/.config/autostart/x.desktop",
            "~/Library/LaunchAgents/x.plist",
            ".git/hooks/pre-commit",
            "/etc/rc.local",
            "/etc/init.d/x",
            "/etc/rc3.d/S99x",
            "/etc/ld.so.preload",
            "~/.ssh/rc",
            "~/.config/fish/config.fish",
            "/etc/update-motd.d/99-x",
            "/etc/systemd/system/x.service.d/override.conf",
            "/tmp/x.service",
            "~/.ssh//rc",
            "~/.ssh/./rc",
            "/var/spool/cron/root",
            "/etc/cron.d/",
            "/etc/systemd/system",
            "/usr/local/bin/git",
            "/usr/bin/x",
            "/bin/x",
            "~/.local/bin/git",
            "/home/u/.local/bin/git",
            "~/bin/git",
            ".envrc",
            "/srv/app/.envrc",
            ".vscode/tasks.json",
            "./app/.vscode/tasks.json",
        ] {
            assert!(a_place_that_runs_on_its_own(path), "{path}");
        }
        for path in [
            "/tmp/s.sh",
            "notes.md",
            "docs/profile.md",
            "/srv/app/hooks.py",
            "~/.config/x.txt",
            "",
            "/",
            "crontab.md",
            "/etc/cron.d/../notes.txt",
            "/srv/rc",
            "/etc/x.d/y",
            "/etc/rcfiles/y",
            "/srv/systemd/x.conf",
            "bin/release",
            "node_modules/.bin/x",
            "/srv/app/bin/x",
            "/usr/share/doc/x",
            ".envrc.example",
            "tasks.json",
            ".vscode/settings.json",
        ] {
            assert!(!a_place_that_runs_on_its_own(path), "{path}");
        }
    }

    /// FAILS ON REVERT: the folders `git` is told to run its hooks from,
    /// and the files under one.
    #[test]
    fn the_hooks_folder_a_line_names_is_read() {
        let named = |line: &str| hooks_folders_named(&crate::shell_words::read_line(line));
        assert_eq!(named("git -c core.hooksPath=hooks commit -m x"), ["hooks"]);
        assert_eq!(named("git -c core.hookspath=.h status"), [".h"]);
        assert_eq!(named("git -ccore.hooksPath=hooks commit"), ["hooks"]);
        assert_eq!(
            named("git -C repo -c core.hooksPath=/tmp/h commit"),
            ["/tmp/h"]
        );
        assert_eq!(named("git config core.hooksPath hooks"), ["hooks"]);
        assert_eq!(
            named("git config --local core.hooksPath .githooks"),
            [".githooks"]
        );
        assert_eq!(named("git config set core.hooksPath hooks"), ["hooks"]);
        assert_eq!(
            named("git config --file .git/config core.hooksPath hooks"),
            ["hooks"]
        );
        assert_eq!(named("sudo git -c core.hooksPath=h commit"), ["h"]);
        assert!(named("git config core.editor vim").is_empty());
        assert!(named("git -c user.name=x commit").is_empty());
        assert!(named("echo core.hooksPath=hooks").is_empty());
        assert!(named("git config --get core.hooksPath").is_empty());
        // The key given to git through its environment.
        assert_eq!(
            named("GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h git commit -m x"),
            ["h"]
        );
        assert_eq!(
            named("env GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=x GIT_CONFIG_KEY_1=core.hookspath GIT_CONFIG_VALUE_1=.h git commit"),
            [".h"]
        );
        assert_eq!(
            named("GIT_CONFIG_PARAMETERS=\"'core.hooksPath'='hooks'\" git commit -m x"),
            ["hooks"]
        );
        assert_eq!(
            named("GIT_CONFIG_PARAMETERS=\"'user.name'='x' 'core.hooksPath=/tmp/h'\" git commit"),
            ["/tmp/h"]
        );
        assert!(named("GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=hooks git commit").is_empty());
        assert!(named("GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=h echo x").is_empty());
        // The key given with --config-env and the variable that holds it.
        assert_eq!(
            named("H=h git --config-env=core.hooksPath=H commit -m x"),
            ["h"]
        );
        assert_eq!(
            named("env H=.h git --config-env core.hookspath=H commit"),
            [".h"]
        );
        assert_eq!(
            named("export H=/tmp/h; git -C repo --config-env=core.hooksPath=H commit"),
            ["/tmp/h"]
        );
        assert_eq!(named("git --config-env=core.hooksPath=PWD commit"), ["."]);
        assert_eq!(named("git --config-env=core.hooksPath=HOME commit"), ["~"]);
        assert!(named("H=h git --config-env=user.name=H commit").is_empty());
        assert!(named("git --config-env=core.hooksPath=UNSET commit").is_empty());
        for (path, folder) in [
            ("hooks/pre-commit", "hooks"),
            ("./hooks/pre-commit", "hooks/"),
            (".h/post-checkout", "./.h"),
            ("/tmp/h/pre-push", "/tmp/h"),
            ("pre-commit", "."),
        ] {
            assert!(under_folder(path, folder), "{path} under {folder}");
        }
        for (path, folder) in [
            ("hooks", "hooks"),
            ("src/hooks/pre-commit", "hooks"),
            ("hooksx/pre-commit", "hooks"),
            ("/tmp/pre-commit", "."),
            ("a/pre-commit", "."),
        ] {
            assert!(!under_folder(path, folder), "{path} under {folder}");
        }
    }
}
