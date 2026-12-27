//! Where Python code writes, for code that may only write to a file the line
//! hands it.
//!
//! Python looks for the modules it imports first in the folder it runs in,
//! so code that writes `csv.py` there and then imports `csv` runs what it
//! wrote; a module of the library may import another long after the first
//! line (`strptime` imports `_strptime`), so where the `import` stands says
//! nothing (found in review 2026-12-26). The rule is of the place written:
//! an argument of the line, or a name written out in the folder one is
//! ([`names_no_module`]).

use super::python_text;

/// Methods and functions that make, move or replace a file in a way not read
/// here.
const PLACES_A_FILE: &[&str] = &[
    "FileIO",
    "FileType",
    "chmod",
    "copy2",
    "copy_into",
    "copyfile",
    "copyfileobj",
    "copytree",
    "hardlink_to",
    "lchmod",
    "link_to",
    "mkdir",
    "move",
    "move_into",
    "rename",
    "shutil",
    "symlink_to",
    "touch",
];

/// Whether each file `code` opens to write is an argument it is given
/// (`sys.argv[1]`), or a file it names in the folder one is
/// (`Path(sys.argv[1], 'x')`). Anything not read as that answers no.
pub(super) fn writes_only_to_its_arguments(code: &str) -> bool {
    let Some(outside) = python_text::strings_blanked(code) else {
        return false;
    };
    let read = Code {
        code,
        outside: &outside,
    };
    if outside.contains("import *") {
        return false;
    }
    let Some(names) = read.names_of_arguments() else {
        return false;
    };
    let mut words = read.words();
    words.all(|(from, to)| read.allows(from, to, &names))
}

/// Whether a file of this name is none Python imports.
pub(super) fn names_no_module(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && ![".py", ".pth", ".so"].iter().any(|end| name.contains(end))
}

/// `code`, and it with its strings blanked: each byte in its place.
struct Code<'a> {
    code: &'a str,
    outside: &'a str,
}

impl Code<'_> {
    /// The names and keywords outside the strings.
    fn words(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        let bytes = self.outside.as_bytes();
        let mut at = 0;
        std::iter::from_fn(move || {
            while at < bytes.len() && !is_word(bytes[at]) {
                at += 1;
            }
            let from = at;
            while at < bytes.len() && is_word(bytes[at]) {
                at += 1;
            }
            (at > from).then_some((from, at))
        })
    }

    /// The names `a = sys.argv[1]` and `a, b = sys.argv[1:]` give an argument
    /// to, each a whole line at the margin; `None` where `sys.argv` stands in
    /// any other place but `open(` and `Path(`, which may change it.
    fn names_of_arguments(&self) -> Option<Vec<String>> {
        let mut names = Vec::new();
        let arguments = self
            .words()
            .filter(|(a, b)| &self.outside[*a..*b] == "argv");
        for (from, to) in arguments {
            let start = from.checked_sub("sys.".len())?;
            if !self.outside.is_char_boundary(start) || &self.outside[start..from] != "sys." {
                return None;
            }
            let end = to + index_of_an_argument(&self.outside[to..])?;
            if self.is_the_first_operand(start, end) {
                continue;
            }
            let line = self.outside[..start].rsplit('\n').next()?;
            let after = self.outside[end..].split('\n').next()?;
            let given = line.trim_end().strip_suffix('=')?;
            if !after.trim().is_empty() || line.starts_with([' ', '\t']) {
                return None;
            }
            for name in given.split(',').map(str::trim) {
                let plain = !name.is_empty()
                    && name.bytes().all(is_word)
                    && !name.starts_with(|c: char| c.is_ascii_digit());
                if !plain || names.iter().any(|kept| kept == name) {
                    return None;
                }
                names.push(name.to_owned());
            }
        }
        Some(names)
    }

    /// Whether `from..to` is the first operand of `open(` or `Path(`, and
    /// whole: nothing sets a name there.
    fn is_the_first_operand(&self, from: usize, to: usize) -> bool {
        let before = &self.outside[..from];
        ["open(", "Path("].iter().any(|call| {
            before
                .strip_suffix(call)
                .is_some_and(|rest| !rest.bytes().last().is_some_and(is_word))
        }) && self.outside[to..].starts_with([')', ','])
    }

    /// Whether the word at `from..to` writes nowhere else.
    fn allows(&self, from: usize, to: usize, names: &[String]) -> bool {
        let word = &self.outside[from..to];
        let (before, after) = (&self.outside[..from], &self.outside[to..]);
        let line = before.rsplit(['\n', ';']).next().unwrap_or_default();
        let imported =
            line.trim_start().starts_with("import ") || line.trim_start().starts_with("from ");
        let defined = line.trim_end().ends_with("def") || line.trim_end().ends_with("class");
        match word {
            // Named again, `Path` and `pathlib` would be anything.
            "Path" => {
                let its_own = line.trim_start().starts_with("from pathlib import ")
                    && !line.split_whitespace().any(|word| word == "as");
                !defined && (after.starts_with('(') || its_own && ends_a_name(after))
            }
            "pathlib" => {
                after.starts_with('.')
                    || line.trim() == "from" && after.starts_with(" import ")
                    || line.trim_start().starts_with("import ")
                        && !line.split_whitespace().any(|word| word == "as")
                        && ends_a_name(after)
            }
            "open" => !defined && after.starts_with('(') && self.opens(from, to, names),
            "write_text" | "write_bytes" => {
                after.starts_with('(') && self.is_of_an_argument(before, names)
            }
            // `text.replace(a, b)`; `Path(a).replace(b)` moves a file.
            "replace" => {
                before.ends_with('.')
                    && self.operands(to).is_some_and(|operands| {
                        operands.len() >= 2 && operands.iter().all(|one| !one.1.starts_with('*'))
                    })
            }
            // `copy.copy(x)` and `list.copy()`; `Path(a).copy(b)` makes a file.
            "copy" => {
                imported && ends_a_name(after)
                    || !before.ends_with('.')
                        && [".copy(", ".deepcopy("]
                            .iter()
                            .any(|call| after.starts_with(call))
                    || before.ends_with('.') && after.starts_with("()")
                    || before
                        .strip_suffix("copy.")
                        .is_some_and(|rest| !rest.bytes().last().is_some_and(is_word_or_dot))
                        && after.starts_with('(')
            }
            word if names.iter().any(|name| name == word) => {
                self.is_the_first_operand(from, to)
                    || line.trim_start() == line
                        && self.outside[from..]
                            .split('\n')
                            .next()
                            .and_then(|rest| rest.split_once('='))
                            .is_some_and(|(_, value)| value.trim_start().starts_with("sys.argv["))
            }
            word => !PLACES_A_FILE.contains(&word),
        }
    }

    /// Whether the call of `open` at `from..to` reads, or writes an argument.
    fn opens(&self, from: usize, to: usize, names: &[String]) -> bool {
        let before = &self.outside[..from];
        let Some(operands) = self.operands(to) else {
            return false;
        };
        if operands
            .iter()
            .any(|(_, text)| text.trim().starts_with('*'))
        {
            return false;
        }
        let method = before.ends_with('.');
        let mut placed = operands.iter().filter(|(_, text)| !text.contains('='));
        let file = if method { None } else { placed.next() };
        let mut mode = placed.next().map(|(at, text)| (*at, text.len()));
        if placed.next().is_some() || !method && file.is_none() {
            return false;
        }
        for (at, text) in operands.iter().filter(|(_, text)| text.contains('=')) {
            let Some((name, value)) = text.split_once('=') else {
                return false;
            };
            match name.trim() {
                "mode" if mode.is_none() => mode = Some((at + name.len() + 1, value.len())),
                "encoding" | "errors" | "newline" => {}
                _ => return false,
            }
        }
        let reads = mode.is_none_or(|(at, long)| {
            text_written_out(&self.code[at..at + long])
                .is_some_and(|mode| mode.contains('r') && !mode.contains(['+', 'w', 'a', 'x']))
        });
        if reads {
            return true;
        }
        match file {
            Some((_, file)) => is_an_argument(file.trim(), names),
            None => self.is_of_an_argument(before, names),
        }
    }

    /// Whether `before` ends in the file a method is asked of, and the whole
    /// of that file is one of these, with nothing beside it:
    ///
    /// - `Path(ARGUMENT).` and `Path(ARGUMENT, 'name').`
    /// - `(Path(ARGUMENT) / 'name').`, which starts its line, a `with` apart
    ///
    /// The bracket that closes the file is followed back to the one that
    /// opens it, so what stands inside is read to its ends: a `Path(` found
    /// somewhere in it said nothing of the rest (found in review 2026-12-26,
    /// `(Path('csv.py') or Path(sys.argv[1])).write_text(x)`).
    fn is_of_an_argument(&self, before: &str, names: &[String]) -> bool {
        let Some(end) = before.strip_suffix('.').map(str::len) else {
            return false;
        };
        let Some(open) = self.bracket_that_opens(end) else {
            return false;
        };
        if let Some(rest) = self.outside[..open].strip_suffix("Path") {
            let from = rest.strip_suffix("pathlib.").map_or(rest.len(), str::len);
            let beside = self.outside[..from].trim_end();
            return !self.outside[..from].bytes().last().is_some_and(is_word)
                && !beside.ends_with('.')
                && self.is_a_path_of_an_argument(from, end, names);
        }
        let line = self.outside[..open].rsplit('\n').next().unwrap_or_default();
        let above = &self.code[..open - line.len()];
        if !matches!(line.trim(), "" | "with")
            || self.code[open - line.len()..open].trim() != line.trim()
            || above.ends_with("\\\n")
            || !self.is_outside_brackets(open)
        {
            return false;
        }
        // As written, so that a comment or a string is no part of it.
        let inner = &self.code[open + 1..end - 1];
        let Some((folder, name)) = inner.rsplit_once('/') else {
            return false;
        };
        let from = open + 1 + folder.len() - folder.trim_start().len();
        self.is_a_path_of_an_argument(from, open + 1 + folder.trim_end().len(), names)
            && text_written_out(name).is_some_and(names_no_module)
    }

    /// Whether the code at `from..to` is all of `Path(ARGUMENT)` or
    /// `Path(ARGUMENT, 'name')`.
    fn is_a_path_of_an_argument(&self, from: usize, to: usize, names: &[String]) -> bool {
        let Some(text) = self.outside.get(from..to) else {
            return false;
        };
        let call = text.strip_prefix("pathlib.").unwrap_or(text);
        if !call.starts_with("Path(") {
            return false;
        }
        let open = to - call.len() + "Path".len();
        if self.bracket_that_opens(to) != Some(open) {
            return false;
        }
        match self.operands(open).as_deref() {
            Some([(_, file)]) => is_an_argument(file.trim(), names),
            Some([(_, folder), (at, name)]) => {
                is_an_argument(folder.trim(), names)
                    && text_written_out(&self.code[*at..at + name.len()])
                        .is_some_and(names_no_module)
            }
            _ => false,
        }
    }

    /// Where the `(` stands whose `)` ends at `end`.
    fn bracket_that_opens(&self, end: usize) -> Option<usize> {
        let bytes = self.outside.as_bytes();
        if end == 0 || bytes.get(end - 1) != Some(&b')') {
            return None;
        }
        let mut depth = 0_usize;
        for at in (0..end).rev() {
            match bytes[at] {
                b')' | b']' | b'}' => depth += 1,
                b'(' | b'[' | b'{' => {
                    depth -= 1;
                    if depth == 0 {
                        return (bytes[at] == b'(').then_some(at);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Whether no bracket is open at `at`, so that a line there starts anew.
    fn is_outside_brackets(&self, at: usize) -> bool {
        let count = |wanted: &[u8]| {
            self.outside.as_bytes()[..at]
                .iter()
                .filter(|byte| wanted.contains(byte))
                .count()
        };
        count(b"([{") == count(b")]}")
    }

    /// What the call whose `(` stands at `open` is given, each with its place.
    fn operands(&self, open: usize) -> Option<Vec<(usize, &str)>> {
        let bytes = self.outside.as_bytes();
        if bytes.get(open) != Some(&b'(') {
            return None;
        }
        let mut found = Vec::new();
        let (mut depth, mut from) = (0_usize, open + 1);
        for (at, byte) in bytes.iter().enumerate().skip(open) {
            match byte {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.checked_sub(1)?,
                b',' if depth == 1 => {
                    found.push((from, &self.outside[from..at]));
                    from = at + 1;
                }
                _ => {}
            }
            if depth == 0 {
                // A string is blank here, so what is written is asked.
                if !self.code[from..at].trim().is_empty() {
                    found.push((from, &self.outside[from..at]));
                }
                return Some(found);
            }
        }
        None
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_word_or_dot(byte: u8) -> bool {
    is_word(byte) || byte == b'.'
}

/// Whether an imported name ends here, with no other name given to it.
fn ends_a_name(after: &str) -> bool {
    let after = after.trim_start_matches([' ', '\t']);
    after.is_empty() || after.starts_with(['\n', ';', ','])
}

/// How long the index is that `text` starts with, where it is an argument of
/// the line (`[1]`, `[1:]`, `[1:3]`) and not the program's own name.
fn index_of_an_argument(text: &str) -> Option<usize> {
    let end = text.strip_prefix('[')?.find(']')? + 1;
    let inner = &text[1..end];
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    let (first, last) = inner.split_once(':').unwrap_or((inner, ""));
    (digits(first) && digits(last) && !first.is_empty() && !first.starts_with('0'))
        .then_some(end + 1)
}

/// Whether `text` is one argument: `sys.argv[1]`, or a name it was given to.
fn is_an_argument(text: &str, names: &[String]) -> bool {
    names.iter().any(|name| name == text)
        || text.strip_prefix("sys.argv").is_some_and(|index| {
            !index.contains(':') && index_of_an_argument(index) == Some(index.len())
        })
}

/// The text of a string written out, with nothing but itself in it.
fn text_written_out(value: &str) -> Option<&str> {
    let value = value.trim();
    ['\'', '"'].iter().find_map(|quote| {
        value
            .strip_prefix(*quote)?
            .strip_suffix(*quote)
            .filter(|text| !text.contains(['\'', '"', '\\']))
    })
}

#[cfg(test)]
mod tests {
    use super::writes_only_to_its_arguments;

    #[test]
    fn a_file_the_line_hands_over_may_be_written() {
        for code in [
            "import sys\nopen(sys.argv[1], 'w').write('id')",
            "import sys\nwith open(sys.argv[2], mode='w', encoding='utf-8') as f:\n    f.write('id')",
            "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text('id')",
            "import sys\nfrom pathlib import Path\nPath(sys.argv[1], 'x').write_text('id')",
            "import sys\nfrom pathlib import Path\na, b = sys.argv[1:]\n\
             Path(b).write_text(Path(a).read_text().replace('x', 'y'))",
            "import sys\nprint(len(open(sys.argv[1]).read()))",
            "print(open('a.csv', 'r', encoding='utf-8').read())",
            "import copy\nprint(copy.copy([1]), [1].copy())",
            "import sys\nfrom pathlib import Path\n(Path(sys.argv[1]) / 'notes.txt').write_text('id')",
            "import pathlib, sys\n(pathlib.Path(sys.argv[1])/\"a.json\").write_text('id')",
            "import sys\nfrom pathlib import Path\na = sys.argv[1]\n\
             with (Path(a) / 'x').open('w') as f:\n    f.write('id')",
        ] {
            assert!(writes_only_to_its_arguments(code), "{code}");
        }
    }

    #[test]
    fn any_other_place_is_not_read_as_one() {
        for code in [
            "open('csv.py', 'w').write('x')\nimport csv",
            "import sys\nfrom pathlib import Path\nPath(sys.argv[1], 'csv.py').write_text('x')",
            "import sys\nfrom pathlib import Path\nPath(sys.argv[1], 'a/b').write_text('x')",
            "import sys\nfrom pathlib import Path\nPath(sys.argv[1], n).write_text('x')",
            "from pathlib import Path\nPath('csv').mkdir()",
            "from pathlib import Path\nPath('a').replace('csv.py')",
            "from pathlib import Path\nPath('a').rename('csv.py')",
            "from pathlib import Path\nPath('a').copy('csv.py')",
            "from pathlib import Path\nPath('csv.py').open('w').write('x')",
            "from pathlib import Path\nPath.write_text(Path('csv.py'), 'x')",
            "from pathlib import Path\nw = Path('csv.py').write_text\nw('x')",
            "import io\nio.open('csv.py', 'w').write('x')",
            "import io\nio.FileIO('csv.py', 'w').write(b'x')",
            "o = open\no('csv.py', 'w').write('x')",
            "from io import open as o\no('csv.py', 'w').write('x')",
            "open(file='csv.py', mode='w').write('x')",
            "open('a', opener=f)",
            "open(*a)",
            "open('csv.py', m).write('x')",
            "open('csv.py', 'r+').write('x')",
            "import sys\nsys.argv[1] = 'csv.py'\nopen(sys.argv[1], 'w').write('x')",
            "import sys\nsys.argv[1], x = 'csv.py', 1\nopen(sys.argv[1], 'w').write('x')",
            "import sys\nfor sys.argv[1] in ['csv.py']: open(sys.argv[1], 'w').write('x')",
            "import sys\nsys.argv.insert(1, 'csv.py')\nopen(sys.argv[1], 'w').write('x')",
            "import sys\na = sys.argv\na[1] = 'csv.py'\nopen(sys.argv[1], 'w').write('x')",
            "import sys\na = sys.argv[1]\na = 'csv.py'\nopen(a, 'w').write('x')",
            "import sys\na = sys.argv[1]\na += '.py'\nopen(a, 'w').write('x')",
            "import sys\na = sys.argv[1]\nfor a in ['csv.py']: open(a, 'w').write('x')",
            "import sys\nopen(sys.argv[1] + '.py', 'w').write('x')",
            "import sys\nopen(sys.argv[0], 'w').write('x')",
            "import sys, pathlib\ndef Path(x): return pathlib.Path('csv.py')\n\
             Path(sys.argv[1]).write_text('x')",
            "import sys, pathlib\nPath = f\nPath(sys.argv[1]).write_text('x')",
            "import types\npathlib = f\npathlib.Path(sys.argv[1]).write_text('x')",
            "from csv import reader as Path\nPath(sys.argv[1]).write_text('x')",
            "from pathlib import Path\nbio = Path('csv.py')\nbio.open('w').write('x')",
        ] {
            assert!(!writes_only_to_its_arguments(code), "{code}");
        }
    }

    /// The file a method is asked of is read from its first bracket to its
    /// last. FAILS ON REVERT of `bracket_that_opens` as the last `(`.
    #[test]
    fn a_path_somewhere_in_the_file_says_nothing_of_the_rest() {
        for file in [
            "(Path(sys.argv[1]) / '/srv/app/csv.py')",
            "(Path(sys.argv[1]) / 'csv.py')",
            "(Path(sys.argv[1]) / '..')",
            "(Path(sys.argv[1]) / ('csv.py'))",
            "(Path(sys.argv[1]) / n)",
            "(Path(sys.argv[1]) / f'{n}')",
            "(Path(sys.argv[1]) / 'a' / 'csv.py')",
            "(Path('csv.py') or Path(sys.argv[1]))",
            "(Path('csv.py') or Path(sys.argv[1]) / 'x')",
            "(Path(sys.argv[1]) and Path('csv.py'))",
            "(Path('csv.py') if 1 else Path(sys.argv[1]))",
            "(Path('csv.py') # Path(sys.argv[1])\n)",
            "(Path('csv.py') # Path(sys.argv[1]) / 'x'\n)",
            "[Path('csv.py'), Path(sys.argv[1])][0]",
            "Path(Path(sys.argv[1]) / '/srv/app/csv.py')",
            "f(Path(sys.argv[1]))",
            "f(Path(sys.argv[1]) / 'x')",
            "f (Path(sys.argv[1]) / 'x')",
            "f \\\n(Path(sys.argv[1]) / 'x')",
            "g(f\n(Path(sys.argv[1]) / 'x')",
            "p. Path(sys.argv[1])",
            "(Path(sys.argv[1]) / 'x').with_name('csv.py')",
        ] {
            for write in ["write_text('x')", "open('w').write('x')"] {
                let code = format!("import sys\nfrom pathlib import Path\n{file}.{write}");
                assert!(!writes_only_to_its_arguments(&code), "{code}");
            }
        }
    }
}
