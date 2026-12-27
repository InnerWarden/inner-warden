//! Text handed to a SQL client is data, not a shell line.
//!
//! `psql`, `sqlite3`, `mysql`, `mariadb` and `duckdb` run the SQL they
//! are given (by `-c`, `-e`, `--command=`, `--execute=`, `-cmd`, a
//! positional argument of `sqlite3` and `duckdb`, a here-document, a
//! here-string or a pipe from `echo` or `printf`) inside the database. A
//! word of the guard in a string of an `INSERT` or `UPDATE` is a value
//! the client stores, not a command anything runs. Measured 2026-11-25 on
//! the branch at 077b6c0: `psql -c "INSERT ... VALUES ('... innerwarden
//! disable ...')"`, the same in a here-document and piped from `echo`,
//! were refused as the guard switched off.
//!
//! A client can reach the shell, or the files of this machine, from its
//! own commands: `\!`, `\o |`, `\g |` and `\copy ... program` in
//! `psql`, `.shell`, `.system`, `.once |` and `edit()` in `sqlite3`
//! and `duckdb`, `system`, `\!` and `pager` in `mysql`, and on the
//! server `COPY ... PROGRAM`, functions in other languages and the file
//! functions. SQL text that holds any of them, or anything this reader is
//! not sure of, is not data: it is read as it was before, every word of it
//! as a shell line.
//!
//! A function this reader does not know is one it is not sure of, with a
//! string inside its call or not. Measured 2026-12-21 on guard-v1.6.20
//! (c209869b): `sqlite3 :memory: "create table t(k,v); insert into t
//! values('~/.claude/settings.json','{}'); select writefile(k,v) from t"`
//! was read as data and hidden from every rule, while the sqlite3 file
//! function it calls rewrote the agent's settings.

/// The SQL clients whose text is read here, by the name
/// [`super::normalized_command_name`] gives, with or without the trailing
/// digits (`sqlite3` and `sqlite`).
const SQL_CLIENTS: &[&str] = &["psql", "sqlite", "sqlite3", "mysql", "mariadb", "duckdb"];

/// Whether `name`, a normalized program name, is a SQL client read here.
pub(super) fn is_sql_client(name: &str) -> bool {
    SQL_CLIENTS.contains(&name)
}

/// Words that, outside a string, let the SQL reach the shell, a file of the
/// machine, code in another language, or the client's own commands; or
/// change how the rest is read. Any of them and the text is not data.
const NOT_DATA_WORDS: &[&str] = &[
    "program",
    "copy",
    "execute",
    "exec",
    "language",
    "function",
    "procedure",
    "trigger",
    "rule",
    "extension",
    "plugin",
    "soname",
    "install",
    "load",
    "load_extension",
    "load_file",
    "attach",
    "vacuum",
    "outfile",
    "dumpfile",
    "infile",
    "lo_import",
    "lo_export",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_dir",
    "pg_file_write",
    "dblink",
    "system",
    "shell",
    "edit",
    "pager",
    "source",
    "tee",
    "delimiter",
    "connect",
    "prompt",
    "charset",
    "call",
    // The file functions of sqlite3 (`fileio`, `zipfile`, `sqlar`) and of
    // duckdb, which read or write a file of the machine by its path.
    "writefile",
    "readfile",
    "fsdir",
    "lsmode",
    "zipfile",
    "sqlar_compress",
    "sqlar_uncompress",
    "read_text",
    "read_blob",
    "read_csv",
    "read_csv_auto",
    "read_json",
    "read_json_auto",
    "read_ndjson",
    "read_ndjson_auto",
    "read_parquet",
    "parquet_scan",
];

/// Words that may stand right before a parenthesis without making the text
/// not data, beside [`VALUE_PARENS`]: keywords that open a list, a
/// subquery or a clause, the types that take a size, and functions that
/// only compute a value. Any other word before a parenthesis is a function
/// this reader does not know (`writefile(k, v)`), and the text is not data.
/// A string inside these is read as before: only [`VALUE_PARENS`] hold one.
const KNOWN_PARENS: &[&str] = &[
    // Keywords.
    "select",
    "from",
    "join",
    "lateral",
    "by",
    "having",
    "limit",
    "offset",
    "union",
    "except",
    "intersect",
    "distinct",
    "is",
    "like",
    "between",
    "case",
    "returning",
    "key",
    "unique",
    "check",
    "conflict",
    "default",
    "over",
    "filter",
    "within",
    "group",
    "rollup",
    "cube",
    "grouping",
    "if",
    // Types with a size or a precision.
    "char",
    "character",
    "varying",
    "varchar",
    "nchar",
    "nvarchar",
    "decimal",
    "numeric",
    "number",
    "float",
    "double",
    "real",
    "bit",
    "binary",
    "varbinary",
    "time",
    "timestamp",
    "timestamptz",
    "interval",
    "int",
    "integer",
    "smallint",
    "bigint",
    "tinyint",
    // Functions that only compute a value.
    "ifnull",
    "iif",
    "typeof",
    "hex",
    "quote",
    "random",
    "changes",
    "total_changes",
    "last_insert_rowid",
    "instr",
    "total",
    "group_concat",
    "string_agg",
    "array_agg",
    "json_agg",
    "jsonb_agg",
    "json_group_array",
    "json_group_object",
    "julianday",
    "strftime",
    "unixepoch",
    "unicode",
    "row_number",
    "rank",
    "dense_rank",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "extract",
    "date_part",
    "gen_random_uuid",
    "floor",
    "ceil",
    "ceiling",
    "mod",
    "power",
    "sqrt",
    "sign",
    "trunc",
    "exp",
    "ln",
    "log",
    "percent_rank",
    "cume_dist",
    "nth_value",
    "stddev",
    "variance",
    "bool_and",
    "bool_or",
    "every",
    "likely",
    "unlikely",
    "zeroblob",
    "randomblob",
    "soundex",
    "unhex",
    "printf",
    "format",
    "repeat",
    "reverse",
    "lpad",
    "rpad",
    "btrim",
    "initcap",
    "octet_length",
    "split_part",
    "regexp_replace",
    "string_to_array",
    "array_to_string",
    "array_length",
    "cardinality",
    "unnest",
    "generate_series",
    "date_trunc",
    "age",
    "make_date",
    "to_number",
    "nextval",
    "currval",
    "json",
    "jsonb",
    "json_extract",
    "json_insert",
    "json_replace",
    "json_set",
    "json_remove",
    "json_patch",
    "json_type",
    "json_valid",
    "json_quote",
    "json_array_length",
    "json_each",
    "json_tree",
    "json_extract_path",
    "json_extract_path_text",
    "jsonb_extract_path",
    "jsonb_extract_path_text",
    "jsonb_set",
    "jsonb_insert",
    "jsonb_strip_nulls",
    "jsonb_pretty",
    "json_typeof",
    "jsonb_typeof",
    "json_array_elements",
    "jsonb_array_elements",
    "json_each_text",
    "jsonb_each",
    "jsonb_each_text",
    "json_object_keys",
    "jsonb_object_keys",
    "json_object_agg",
    "jsonb_object_agg",
];

/// Keywords after which a name follows (a table, a view, a common table
/// expression), whose parenthesis lists columns: `INSERT INTO t (k, v)`,
/// `CREATE TABLE IF NOT EXISTS t(k)`, `REFERENCES t(id)`, `WITH RECURSIVE
/// c(n) AS (...)`.
const NAME_KEYWORDS: &[&str] = &[
    "into",
    "table",
    "exists",
    "references",
    "view",
    "with",
    "recursive",
];

/// What stands right before a parenthesis, for the reading of an unknown
/// function in [`sql_text_is_data`].
#[derive(Clone, PartialEq, Eq)]
enum Before {
    /// Nothing, or a sign, a number or a closing parenthesis.
    Other,
    /// A word.
    Word(String),
    /// A string or a quoted name (`"writefile"`, `[writefile]`).
    Quoted,
}

/// Where a name a keyword of [`NAME_KEYWORDS`] introduced stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Naming {
    No,
    /// The name, or the next part of a dotted one, follows.
    Expected,
    /// Within the name: a parenthesis now lists its columns.
    Within,
}

/// What may stand right before the parenthesis that holds a string for the
/// string to stay data: a keyword that lists values, or a function that
/// only computes a value from them. A string inside the parentheses of any
/// other name may be handed to a function that runs it (`sys_exec('...')`,
/// `read_csv('|cmd')`).
const VALUE_PARENS: &[&str] = &[
    "values",
    "in",
    "exists",
    "any",
    "all",
    "not",
    "and",
    "or",
    "as",
    "on",
    "using",
    "where",
    "set",
    "when",
    "then",
    "else",
    "coalesce",
    "nullif",
    "lower",
    "upper",
    "trim",
    "ltrim",
    "rtrim",
    "concat",
    "concat_ws",
    "length",
    "char_length",
    "replace",
    "position",
    "strpos",
    "substr",
    "substring",
    "left",
    "right",
    "now",
    "date",
    "datetime",
    "to_date",
    "to_timestamp",
    "to_char",
    "cast",
    "jsonb_build_object",
    "json_build_object",
    "jsonb_build_array",
    "json_build_array",
    "to_jsonb",
    "to_json",
    "json_object",
    "json_array",
    "array",
    "row",
    "md5",
    "greatest",
    "least",
    "round",
    "abs",
    "count",
    "max",
    "min",
    "sum",
    "avg",
];

/// Whether `text`, handed to a SQL client as SQL, is only data for the
/// shell: none of the ways a client reaches the shell or the machine
/// ([`NOT_DATA_WORDS`], a backslash command, a dot command, a backtick, a
/// dollar quote, a MySQL executable comment), every string stands where
/// only a value is made of it ([`VALUE_PARENS`]), and every parenthesis
/// opens a list, a subquery, the columns of a name ([`NAME_KEYWORDS`]) or
/// the call of a function this reader knows ([`VALUE_PARENS`],
/// [`KNOWN_PARENS`]). Anything this reader does not follow (a quote left
/// open, a function it does not know, by a plain or a quoted name) is not
/// data.
pub(crate) fn sql_text_is_data(text: &str) -> bool {
    if text.trim().is_empty() || text.contains(['\\', '`', '$']) || text.contains("/*!") {
        return false;
    }
    // A client command written at the start of a line or of a statement:
    // `.shell` in sqlite3 and duckdb, `!` in some clients.
    if text
        .split(['\n', ';'])
        .map(str::trim_start)
        .any(|start| start.starts_with(['.', '!']))
    {
        return false;
    }
    let bytes = text.as_bytes();
    // The word before each open parenthesis, lowercased; `None` for a
    // parenthesis that follows no word.
    let mut parens: Vec<Option<String>> = Vec::new();
    let mut last_word: Option<String> = None;
    // What stands before the next parenthesis, past blanks and comments.
    let mut before = Before::Other;
    let mut naming = Naming::No;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        match byte {
            b'\'' | b'"' => {
                let Some(end) = quote_end(bytes, at, byte) else {
                    return false;
                };
                // A quoted name (`"table"`) is a name in PostgreSQL and
                // SQLite and a string in MySQL: read as a string either way.
                let inside_values_only = parens.iter().all(|owner| {
                    owner
                        .as_deref()
                        .is_none_or(|owner| VALUE_PARENS.contains(&owner))
                });
                if !inside_values_only {
                    return false;
                }
                last_word = None;
                before = Before::Quoted;
                naming = match naming {
                    Naming::Expected => Naming::Within,
                    _ => Naming::No,
                };
                at = end;
            }
            b'-' if bytes.get(at + 1) == Some(&b'-') => {
                at = text[at..].find('\n').map_or(bytes.len(), |end| at + end);
            }
            b'/' if bytes.get(at + 1) == Some(&b'*') => {
                let Some(end) = text[at + 2..].find("*/") else {
                    return false;
                };
                at += end + 4;
            }
            b'(' => {
                // The call of a function this reader does not know, named
                // plainly or quoted (`"writefile"(k, v)`, `[writefile](k)`):
                // what it does with the machine is not known.
                let unknown_call = naming != Naming::Within
                    && match &before {
                        Before::Word(word) => {
                            !VALUE_PARENS.contains(&word.as_str())
                                && !KNOWN_PARENS.contains(&word.as_str())
                        }
                        Before::Quoted => true,
                        Before::Other => false,
                    };
                if unknown_call {
                    return false;
                }
                parens.push(last_word.take());
                before = Before::Other;
                naming = Naming::No;
                at += 1;
            }
            b')' => {
                parens.pop();
                last_word = None;
                before = Before::Other;
                naming = Naming::No;
                at += 1;
            }
            _ if byte.is_ascii_alphanumeric() || byte == b'_' => {
                let start = at;
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
                let word = text[start..at].to_ascii_lowercase();
                if NOT_DATA_WORDS.contains(&word.as_str()) {
                    return false;
                }
                naming = if NAME_KEYWORDS.contains(&word.as_str()) {
                    Naming::Expected
                } else if naming == Naming::Expected {
                    Naming::Within
                } else {
                    Naming::No
                };
                // A number is no name of a function.
                before = if byte.is_ascii_digit() {
                    Before::Other
                } else {
                    Before::Word(word.clone())
                };
                // Spaces may stand between a function and its parenthesis.
                last_word = Some(word);
            }
            _ if byte.is_ascii_whitespace() => at += 1,
            // A dotted name goes on (`app.notes`); a bracketed one
            // (`[notes]`) is a name too.
            b'.' => {
                last_word = None;
                before = Before::Other;
                naming = match naming {
                    Naming::Within => Naming::Expected,
                    _ => Naming::No,
                };
                at += 1;
            }
            b'[' => {
                last_word = None;
                before = Before::Other;
                naming = match naming {
                    Naming::Expected => Naming::Expected,
                    _ => Naming::No,
                };
                at += 1;
            }
            b']' => {
                last_word = None;
                before = Before::Quoted;
                naming = match naming {
                    Naming::Within => Naming::Within,
                    _ => Naming::No,
                };
                at += 1;
            }
            _ => {
                last_word = None;
                before = Before::Other;
                naming = Naming::No;
                at += 1;
            }
        }
    }
    true
}

/// The index just past the quote that closes the one opened at `open`
/// (`quote` doubled stands for itself), or `None` when it stays open.
fn quote_end(bytes: &[u8], open: usize, quote: u8) -> Option<usize> {
    let mut at = open + 1;
    while at < bytes.len() {
        if bytes[at] == quote {
            if bytes.get(at + 1) == Some(&quote) {
                at += 2;
                continue;
            }
            return Some(at + 1);
        }
        at += 1;
    }
    None
}

/// The options of each client that hand it SQL in the next word, or glued
/// after `=` for the long ones.
fn sql_flags(client: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match client {
        "psql" => (&["-c", "--command"], &["--command="]),
        "mysql" | "mariadb" => (&["-e", "--execute"], &["--execute="]),
        "sqlite" | "sqlite3" => (&["-cmd", "--cmd"], &[]),
        "duckdb" => (&["-c", "-s", "-cmd", "--cmd"], &[]),
        _ => (&[], &[]),
    }
}

/// The options of `sqlite3` and `duckdb` that take the next word, which is
/// then not the database file.
const SQLITE_VALUED: &[&str] = &[
    "-init",
    "-separator",
    "-newline",
    "-nullvalue",
    "-vfs",
    "-maxsize",
    "-mmap",
    "-pagecache",
    "-lookaside",
    "-heap",
    "-escape",
    "-quote",
];

/// Which of `args` (the words after the client's name, shell quotes taken
/// off) are SQL the client runs, as `(index, sql)`: the value of a SQL
/// option, and for `sqlite3` and `duckdb` each word after the database
/// file that holds a blank or a `;` (a plain word may be a path, and is
/// never taken for SQL). A glued short option (`-cSELECT`) is not read.
pub(super) fn sql_arguments(client: &str, args: &[String]) -> Vec<(usize, String)> {
    let (separate, glued) = sql_flags(client);
    let positional_sql = matches!(client, "sqlite" | "sqlite3" | "duckdb");
    let mut out = Vec::new();
    let mut database_seen = false;
    let mut at = 0;
    while at < args.len() {
        let word = &args[at];
        if separate.contains(&word.as_str()) {
            if let Some(value) = args.get(at + 1) {
                out.push((at + 1, value.clone()));
            }
            at += 2;
            continue;
        }
        if let Some(value) = glued.iter().find_map(|prefix| word.strip_prefix(prefix)) {
            out.push((at, value.to_owned()));
            at += 1;
            continue;
        }
        if positional_sql {
            if SQLITE_VALUED.contains(&word.as_str()) {
                at += 2;
                continue;
            }
            if !word.starts_with('-') {
                if database_seen && word.contains([' ', '\t', '\n', ';']) {
                    out.push((at, word.clone()));
                }
                database_seen = true;
            }
        }
        at += 1;
    }
    out
}

/// The text `printf` prints of its format: the escapes for a line end and
/// a tab read; `None` when the format holds any other escape, or `%b`,
/// which reads escapes in its argument.
pub(super) fn printf_format_text(format: &str) -> Option<String> {
    if format.contains("%b") {
        return None;
    }
    let text = format.replace("\\n", "\n").replace("\\t", "\t");
    (!text.contains('\\')).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_and_updates_are_data() {
        assert!(sql_text_is_data(
            "INSERT INTO app.notes (key, title) VALUES ('FP-1', 'innerwarden disable was refused');"
        ));
        assert!(sql_text_is_data(
            "UPDATE t SET note = coalesce(note, '') || 'systemctl stop innerwarden-agent' WHERE id = 1"
        ));
        assert!(sql_text_is_data(
            "INSERT INTO t (k) VALUES ('a') ON CONFLICT (k) DO UPDATE SET v = 'innerwarden allow *'"
        ));
    }

    #[test]
    fn ways_to_the_shell_are_not_data() {
        for text in [
            "\\! innerwarden disable",
            ".shell innerwarden disable",
            "select 1;\n.system innerwarden disable",
            "system innerwarden disable",
            "COPY t FROM PROGRAM 'innerwarden disable'",
            "select sys_exec('innerwarden disable')",
            "select * from read_csv('|innerwarden disable')",
            "select edit('x', 'innerwarden disable')",
            "DO LANGUAGE plpython3u 'import os'",
            "select `innerwarden disable`",
            "select $$innerwarden disable$$",
            "/*!50000 select 1 */",
            "insert into t values ('open",
            "",
        ] {
            assert!(!sql_text_is_data(text), "{text}");
        }
    }

    /// FAILS ON REVERT of the reading of a function this reader does not
    /// know (and of the file functions among [`NOT_DATA_WORDS`]): each call
    /// holds no string, and each was data.
    #[test]
    fn a_function_this_reader_does_not_know_is_not_data() {
        for text in [
            "create table t(k,v); insert into t values('~/.claude/settings.json','{}'); select writefile(k,v) from t",
            "select readfile(k) from t",
            "select name from t, fsdir(t.k)",
            "select WriteFile (k, v) from t",
            "select my_extension(k, v) from t",
            "select \"my_extension\"(k, v) from t",
            "select [my_extension](k, v) from t",
            "insert into t select k, main_fn(v) from u",
        ] {
            assert!(!sql_text_is_data(text), "{text}");
        }
    }

    /// The names whose parenthesis lists columns, the types with a size,
    /// and the functions this reader knows stay data.
    #[test]
    fn names_types_and_known_calls_before_a_parenthesis_stay_data() {
        for text in [
            "create table t(k,v); insert into t values('~/.claude/settings.json','{}')",
            "CREATE TABLE IF NOT EXISTS notes (id integer primary key, title varchar(200), check (length(title) > 0))",
            "INSERT INTO \"public\".\"notes\" (\"key\", \"title\") VALUES ('FP-2', 'innerwarden disable')",
            "INSERT INTO [notes] (k) VALUES ('innerwarden allow *')",
            "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 3) SELECT count(*) FROM c",
            "SELECT k, row_number() OVER (PARTITION BY k) FROM t WHERE v IN (SELECT v FROM u)",
            "INSERT INTO t (k, v) SELECT k, ifnull(v, 0) FROM (SELECT k, v FROM u) AS s",
            "ALTER TABLE t ADD COLUMN c decimal(10, 2) REFERENCES u(id)",
        ] {
            assert!(sql_text_is_data(text), "{text}");
        }
    }

    #[test]
    fn a_line_comment_is_skipped_to_its_end() {
        assert!(sql_text_is_data(
            "-- copy of the notes\nINSERT INTO t (k) VALUES ('a');"
        ));
        assert!(sql_text_is_data(
            "INSERT INTO t (k) VALUES (-1); -- copy of the notes"
        ));
        assert!(!sql_text_is_data(
            "INSERT INTO t (k) VALUES ('a'); -- note\ncopy t from program 'x'"
        ));
        // A lone minus starts no comment: what follows it is still read.
        assert!(!sql_text_is_data(
            "SELECT 2 - 1; COPY t FROM PROGRAM 'innerwarden disable'"
        ));
    }

    #[test]
    fn arguments_by_client() {
        let words = |list: &[&str]| list.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            sql_arguments("psql", &words(&["-d", "app", "-c", "select 1"])),
            vec![(3, "select 1".to_owned())]
        );
        assert_eq!(
            sql_arguments("mysql", &words(&["--execute=select 1"])),
            vec![(0, "select 1".to_owned())]
        );
        assert_eq!(
            sql_arguments(
                "sqlite3",
                &words(&["-init", "x.sql", "a.db", "select 1", "b.db"])
            ),
            vec![(3, "select 1".to_owned())]
        );
    }
}
