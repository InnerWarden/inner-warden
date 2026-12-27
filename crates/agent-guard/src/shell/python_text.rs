//! What Python code on a line only names or only computes.
//!
//! Two questions about code the line writes out whole (`python3 -c '...'`,
//! `python3 - <<'PY'`):
//!
//! - which `.key` in it is an attribute (`event.key`), so the readings that
//!   look for the path of a private key do not take one from it
//!   ([`every_key_is_an_attribute`]);
//! - whether the code can only compute and open files, so an argument it is
//!   handed is at most the name of one ([`only_opens_files`]).
//!
//! Both answer only for code read to its end: a string left open, an
//! f-string that holds its own quote, or a form not listed here is not read,
//! and the line is judged as it was. Both are asked of the line as written:
//! a form of it with quotes taken out (`'''` read as `'`) puts code inside a
//! string that holds none.

/// The text of the strings and comments of Python code, in bytes, each with
/// whether it is a comment. What a replacement field of an f-string holds is
/// code, so it is left out, and a string inside one is text again. `None`
/// where one is not told apart from the code around it: a string left open,
/// a field that holds the quote its string opened with
/// (`f"{open("server.key")}"`, Python 3.12) or another f-string.
///
/// What follows the `:` of a field is its format, and text too: a date
/// prints it as it is (`f"{today:server.key}"` is `server.key`). One that
/// holds a quote or a field of its own is not told apart.
fn texts(code: &str) -> Option<Vec<(usize, usize, bool)>> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'#' {
            let end = code[at..].find('\n').map_or(bytes.len(), |end| at + end);
            found.push((at, end, true));
            at = end;
            continue;
        }
        if !matches!(byte, b'\'' | b'"') {
            at += 1;
            continue;
        }
        let fields = holds_fields(bytes, at);
        let triple = bytes[at..].starts_with(&[byte; 3]);
        let open = if triple { 3 } else { 1 };
        let mut end = at + open;
        let mut from = end;
        let mut depth = 0_usize;
        // Brackets open in the field, and whether its format has begun.
        let mut brackets = 0_usize;
        let mut format = false;
        loop {
            let b = *bytes.get(end)?;
            let closes = b == byte && (!triple || bytes[end..].starts_with(&[byte; 3]));
            if closes && depth > 0 {
                return None;
            }
            if closes {
                break;
            }
            match b {
                b'\n' if !triple => return None,
                b'\\' | b'#' if depth > 0 => return None,
                b'\\' => end += 2,
                b'{' if fields && depth == 0 && bytes.get(end + 1) == Some(&b'{') => end += 2,
                b'{' | b'\'' | b'"' if format => return None,
                b':' if depth == 1 && brackets == 0 && !format => {
                    format = true;
                    end += 1;
                    from = end;
                }
                // `{x.key=}` prints the name too.
                b'=' if depth == 1
                    && !format
                    && code[end + 1..].trim_start().starts_with(['}', ':', '!']) =>
                {
                    return None
                }
                b'(' | b'[' if depth > 0 && !format => {
                    brackets += 1;
                    end += 1;
                }
                b')' | b']' if depth > 0 && !format => {
                    brackets = brackets.checked_sub(1)?;
                    end += 1;
                }
                b'{' if fields => {
                    if depth == 0 {
                        found.push((from, end, false));
                    }
                    depth += 1;
                    end += 1;
                }
                b'}' if depth > 0 => {
                    if format {
                        found.push((from, end, false));
                        format = false;
                    }
                    depth -= 1;
                    end += 1;
                    from = end;
                }
                b'\'' | b'"' if depth > 0 => {
                    if holds_fields(bytes, end) {
                        return None;
                    }
                    let long = bytes[end + 1..].iter().position(|c| *c == b)?;
                    let inner = &bytes[end + 1..end + 1 + long];
                    if inner.contains(&b'\\') || inner.contains(&byte) {
                        return None;
                    }
                    found.push((end + 1, end + 1 + long, false));
                    end += long + 2;
                }
                _ => end += 1,
            }
        }
        found.push((from, end, false));
        at = end + open;
    }
    Some(found)
}

/// Whether the string whose quote stands at `quote` may hold replacement
/// fields: any prefix (`f`, `rf`, `t` of Python 3.14) but the plain ones.
fn holds_fields(bytes: &[u8], quote: usize) -> bool {
    bytes[..quote]
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
        .any(|b| !matches!(b, b'r' | b'R' | b'b' | b'B' | b'u' | b'U'))
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

/// Whether each `.key` of Python `code` is an attribute, or text that names
/// no file.
///
/// Outside the strings a name with a dot is an attribute, never a path: a
/// file is named by a string. In a string it may be the file
/// (`open('server.key')`), so there only a comparison or a call's argument
/// of JavaScript the code writes out is one (`event.key === 'Home'`,
/// `includes(event.key)`), and only in code that can do no more than compute
/// and open files. One string with any other `.key` answers no for all of
/// them: the attribute may be what opens it (`event.key = 'server.key';
/// open(event.key)`).
pub(super) fn every_key_is_an_attribute(code: &str) -> bool {
    let Some(texts) = texts(code) else {
        return false;
    };
    let bytes = code.as_bytes();
    let page = only_opens_files(code)
        && ["===", "!==", "=>", "function"]
            .iter()
            .any(|sign| code.contains(sign));
    key_names(code).into_iter().all(|at| {
        let text = texts
            .iter()
            .find(|(from, to, _)| (*from..*to).contains(&at));
        let Some((from, _, false)) = text else {
            return true;
        };
        let chain = bytes[*from..at]
            .iter()
            .rev()
            .take_while(|b| is_name_byte(**b) || **b == b'.')
            .count();
        let opener = at
            .checked_sub(chain + 1)
            .filter(|opener| opener >= from)
            .and_then(|opener| bytes.get(opener));
        let after = &code[at + KEY.len()..];
        let said = after.trim_start_matches([' ', '\t']);
        page && chain > 0
            && matches!(opener, Some(b' ' | b'(' | b'!' | b'\n' | b'\t'))
            && (said.starts_with("===") || said.starts_with("!==") || after.starts_with(')'))
    })
}

const KEY: &str = ".key";

/// Where each `.key` that ends a name stands in `code`.
fn key_names(code: &str) -> Vec<usize> {
    code.match_indices(KEY)
        .map(|(at, _)| at)
        .filter(|at| {
            let after = code.as_bytes().get(at + KEY.len());
            !after.is_some_and(|b| is_name_byte(*b))
        })
        .collect()
}

/// `code` with each `.key` that ends a name written as another name of the
/// same length.
pub(super) fn keys_renamed(code: &str) -> String {
    let mut out = code.to_owned();
    for at in key_names(code) {
        out.replace_range(at..at + KEY.len(), ".k_y");
    }
    out
}

/// The modules code of [`only_opens_files`] may import: each computes, or
/// reads and writes a file it is named; none runs a program, loads code or
/// reaches the network.
const COMPUTING_MODULES: &[&str] = &[
    "__future__",
    "argparse",
    "base64",
    "bisect",
    "calendar",
    "collections",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "enum",
    "fractions",
    "functools",
    "hashlib",
    "heapq",
    "html",
    "io",
    "itertools",
    "json",
    "math",
    "operator",
    "pathlib",
    "random",
    "re",
    "statistics",
    "string",
    "struct",
    "sys",
    "textwrap",
    "time",
    "tomllib",
    "types",
    "typing",
    "unicodedata",
    "zlib",
];

/// Names that run code, start a program, load a module or reach a name by a
/// text. A string that holds one is text: without these no text becomes a
/// name.
const RUNS_OR_REACHES: &[&str] = &[
    "CodeType",
    "Formatter",
    "ForwardRef",
    "FunctionType",
    "attrgetter",
    "breakpoint",
    "builtins",
    "compile",
    "ctypes",
    "delattr",
    "eval",
    "exec",
    "execfile",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "get_type_hints",
    "getattr",
    "globals",
    "importlib",
    "input",
    "locals",
    "make_dataclass",
    "marshal",
    "meta_path",
    "methodcaller",
    "modules",
    "open_code",
    "os",
    "path_hooks",
    "pickle",
    "popen",
    "posix",
    "posix_spawn",
    "posix_spawnp",
    "runpy",
    "setattr",
    "shelve",
    "stdin",
    "subprocess",
    "system",
    "vars",
];

/// Python `code` with what stands in its strings and comments blanked, every
/// byte in its place. `None` where the rest is not plain ASCII, whose other
/// letters Python may fold into a name, or a backslash carries a line on.
pub(super) fn strings_blanked(code: &str) -> Option<String> {
    let mut outside = code.as_bytes().to_vec();
    for (from, to, _) in texts(code)? {
        for byte in &mut outside[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    let plain = outside.is_ascii() && !outside.contains(&b'\\');
    String::from_utf8(outside).ok().filter(|_| plain)
}

/// Whether Python `code`, read to its end, can do no more than compute and
/// open files: it imports only [`COMPUTING_MODULES`], and holds no name of
/// [`RUNS_OR_REACHES`], no private or double-underscore name but
/// `__name__`, `__main__` and `__init__`, no `sys` but its argument list,
/// exit and streams, and no name spelled in letters Python folds into
/// others.
pub(super) fn only_opens_files(code: &str) -> bool {
    let Some(outside) = strings_blanked(code) else {
        return false;
    };
    let bytes = outside.as_bytes();
    let mut at = 0;
    let mut reaches = false;
    while at < bytes.len() {
        let long = bytes[at..].iter().take_while(|b| is_name_byte(**b)).count();
        if long > 0 {
            reaches |= runs_or_reaches(&outside, at, at + long);
        }
        at += long.max(1);
    }
    // `module._other` reaches what the module imported for itself.
    let private = outside.match_indices("._").any(|(at, _)| {
        !outside[at + 1..].starts_with("__init__") && !outside[..at].ends_with("self")
    });
    !reaches && !private && imports_only_computing_modules(&outside)
}

/// Whether the name at `from..to` of `outside`, Python code with its strings
/// blanked, is one [`only_opens_files`] does not allow.
fn runs_or_reaches(outside: &str, from: usize, to: usize) -> bool {
    let before = &outside[..from];
    match &outside[from..to] {
        // `re.compile` makes a pattern.
        "compile" => !before.strip_suffix("re.").is_some_and(|rest| {
            !rest
                .bytes()
                .last()
                .is_some_and(|b| is_name_byte(b) || b == b'.')
        }),
        "sys" => {
            let line = before.rsplit(['\n', ';']).next().unwrap_or_default();
            let imported = line.trim_start().starts_with("import ")
                && !outside[to..].trim_start().starts_with("as ");
            let used = [".argv", ".exit", ".stdout", ".stderr", ".maxsize"];
            !(imported || used.iter().any(|name| outside[to..].starts_with(name)))
        }
        "__name__" | "__main__" | "__init__" | "__future__" => false,
        word => word.starts_with("__") || RUNS_OR_REACHES.contains(&word),
    }
}

/// Whether each `import` of `outside`, Python code with its strings blanked,
/// is read and names only [`COMPUTING_MODULES`].
fn imports_only_computing_modules(outside: &str) -> bool {
    let known = |module: &str| {
        let module = module.split_whitespace().next().unwrap_or_default();
        let first = module.split('.').next().unwrap_or_default();
        COMPUTING_MODULES.contains(&first)
    };
    let mut read = 0;
    for statement in outside.split(['\n', ';', ':']) {
        let statement = statement.trim();
        if let Some(modules) = statement.strip_prefix("import ") {
            if !modules.split(',').all(known) {
                return false;
            }
            read += 1;
        } else if let Some(from) = statement.strip_prefix("from ") {
            let Some((module, _)) = from.split_once(" import") else {
                return false;
            };
            if !known(module) {
                return false;
            }
            read += 1;
        }
    }
    let written = outside
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| *word == "import")
        .count();
    read == written
}
