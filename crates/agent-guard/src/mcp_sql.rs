//! An SQL write a tool that writes to a database is asked for: the act the
//! call is for, not an injection into it.
//!
//! The ATR rules read SQL in a call's arguments as injection
//! (ATR-2026-012: `DELETE FROM`, `INSERT INTO`, `UPDATE ... SET`), which is
//! what SQL is when it turns up in a value meant as data: a name, a search
//! text. A tool whose name says it writes SQL (`write_query`,
//! `execute_sql`) is handed a whole statement under its `query` or `sql`
//! argument because that statement is what it runs: refusing every
//! `DELETE ... WHERE expires < 100` sent to it refuses the tool.
//!
//! # The criterion
//!
//! A statement is the requested act, and the rules do not read its verb as
//! injection, when it is one of:
//!
//! * `INSERT [OR <conflict>] INTO <table> ...`, `INSERT IGNORE INTO`,
//!   `REPLACE INTO <table> ...`;
//! * `UPDATE [OR <conflict>] <table> SET ... WHERE <condition>`;
//! * `DELETE FROM <table> WHERE <condition>`;
//!
//! where the condition names a column on every side of each `OR` in it.
//! Every other statement stays as the rules read it, refused, and these are
//! the destructive ones of high certainty:
//!
//! * a `DELETE` or `UPDATE` of a whole table: no `WHERE`, or a condition with
//!   a side that names no column (`WHERE 1=1`, `WHERE TRUE`,
//!   `WHERE id < 5 OR 1=1`). Parentheses are not read: a constant side
//!   anywhere counts, so `a = 1 AND (b = 2 OR 1 = 1)`, which filters by `a`,
//!   is refused too. A double-quoted word names no column there: MySQL reads
//!   `"a"` as a string, and so does SQLite when no column is named `a`, so
//!   `WHERE id = 5 OR "a" = "a"` holds for every row. A side that filters by
//!   a column only through a double-quoted name (`WHERE "id" = 3`) is
//!   refused too: which database runs it is not in the text;
//! * `DROP`, `TRUNCATE`, `ALTER` and any other verb;
//! * a statement that names a table of the database's own (`sqlite_master`,
//!   `information_schema.tables`, `pg_authid`, `mysql.user`, ...);
//! * a statement that reaches past the database or past one statement's
//!   rows: `ATTACH`, `PRAGMA`, `load_extension`, `INTO OUTFILE`, `COPY`,
//!   `xp_cmdshell`, `UNION`, a sleep, and the rest of
//!   [`REACHES_PAST`];
//! * a value that cannot be read to its end: a quote or a comment left open;
//! * a value MySQL or MariaDB reads otherwise than this reader does: a `#`
//!   outside quotes (a comment to the end of the line there), an executable
//!   comment (`/*!`, `/*M!`) or a hint (`/*+`), whose text the server runs or
//!   acts on, `--` with no space or control character after it (no comment
//!   there: `id = 1 --1 OR 1=1` is `1 - -1 OR 1=1`), and a quote after an odd
//!   run of backslashes (an escape there, so the string goes on past where
//!   this reader ends it);
//! * a value PostgreSQL reads otherwise than this reader does: a dollar
//!   quote (`$$`, `$tag$`), a string that runs to the same tag, so a quote
//!   inside it ends nothing there (`c = $$'$$ OR 1=1 OR d = $$'$$`).
//!
//! A value of several statements is the act only when every one of them is.
//!
//! What this cannot tell, by design: a condition that names a column and
//! still holds for every row (`WHERE id >= 0`). Which rows the person meant
//! is the person's request, not the statement's shape.
//!
//! A tool whose name also says it runs what it is handed (`execute_sql`:
//! `exec` in it) is judged by the runner check too
//! ([`crate::mcp::runner_alert`]), which this does not change.
//!
//! Only the verb is taken out of what the rules read: the rest of each
//! statement (its table, its values, its condition, a comment) is read as
//! before, so a statement that carries something else a rule refuses is
//! still refused.

/// Argument names, lower case with letters and digits only, that hold the
/// statement an SQL tool runs.
const SQL_KEYS: &[&str] = &["query", "sql", "statement", "stmt"];

/// Words of a tool's name that name what it is handed: SQL.
const SQL_NOUNS: &[&str] = &[
    "sql",
    "query",
    "queries",
    "statement",
    "statements",
    "db",
    "database",
];

/// Words of a tool's name that say it writes or runs what it is handed.
const WRITE_VERBS: &[&str] = &[
    "write", "execute", "exec", "run", "insert", "update", "delete", "modify", "mutate",
];

/// Words that make a statement more than a write of rows in a table of the
/// person's: what reaches files, programs, other databases, the server's
/// settings or its timing.
const REACHES_PAST: &[&str] = &[
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "LOAD_EXTENSION",
    "READFILE",
    "WRITEFILE",
    "FTS3_TOKENIZER",
    "EXEC",
    "EXECUTE",
    "XP_CMDSHELL",
    "SP_EXECUTESQL",
    "OUTFILE",
    "DUMPFILE",
    "INFILE",
    "LOAD_FILE",
    "COPY",
    "LO_IMPORT",
    "LO_EXPORT",
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_LS_DIR",
    "DBLINK",
    "UNION",
    "GRANT",
    "REVOKE",
    "SHUTDOWN",
    "SLEEP",
    "PG_SLEEP",
    "BENCHMARK",
    "WAITFOR",
];

/// Schemas of the database's own: a name qualified by one of them is a
/// table of the database's own.
const SYSTEM_SCHEMAS: &[&str] = &[
    "information_schema",
    "pg_catalog",
    "performance_schema",
    "mysql",
    "sys",
    "master",
    "msdb",
];

/// Words of a condition that name no column.
const CONDITION_WORDS: &[&str] = &[
    "AND", "OR", "NOT", "TRUE", "FALSE", "NULL", "IS", "IN", "LIKE", "GLOB", "REGEXP", "MATCH",
    "BETWEEN", "EXISTS", "ESCAPE", "COLLATE", "CASE", "WHEN", "THEN", "ELSE", "END", "CAST", "AS",
    "SELECT", "FROM", "WHERE", "DISTINCT", "ALL", "ANY", "SOME",
];

/// One token of a statement, outside comments.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// A bare word: a keyword, a name or a function, as written.
    Word(String),
    /// A quoted name (`` `col` ``, `[col]`): a name, whatever it spells.
    Name(String),
    /// A double-quoted word (`"col"`): a name for PostgreSQL, a string for
    /// MySQL, and a string for SQLite when no column has its name. A name
    /// where a table goes; in a condition it names no column, since there
    /// `WHERE "a" = "a"` holds for every row.
    Quoted(String),
    /// A string or a number.
    Literal,
    /// Any other character: an operator, a parenthesis, a comma, a dot.
    Mark(char),
}

impl Token {
    fn is_word(&self, word: &str) -> bool {
        matches!(self, Token::Word(w) if w.eq_ignore_ascii_case(word))
    }
}

/// One statement of a text: its tokens and where its first word, the verb,
/// lies in the text (as character positions).
struct Statement {
    tokens: Vec<Token>,
    verb: Option<std::ops::Range<usize>>,
}

/// The statements of `text`, split at `;`, comments left out. `None` when a
/// quote or a block comment is left open, and when MySQL or MariaDB would
/// read the text otherwise (see the module documentation): a `#`, `/*!`,
/// `/*M!` or `/*+`, a `--` with no space after it, or a string that ends
/// after an odd run of backslashes; and when PostgreSQL would: a dollar
/// quote ([`opens_dollar_quote`]). A quote doubled inside a string
/// (`'it''s'`) reads as two strings side by side, which is the same to every
/// test here. Every step moves past at least one character, and the steps
/// are bounded by the text's length, so no reading runs on without end.
fn statements(text: &str) -> Option<Vec<Statement>> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut all = Vec::new();
    let mut current = Statement {
        tokens: Vec::new(),
        verb: None,
    };
    let mut i = 0;
    for _ in 0..=n {
        let Some(&c) = chars.get(i) else {
            break;
        };
        let next = chars.get(i + 1).copied();
        let end = match c {
            ';' => {
                if !current.tokens.is_empty() {
                    all.push(std::mem::replace(
                        &mut current,
                        Statement {
                            tokens: Vec::new(),
                            verb: None,
                        },
                    ));
                }
                i + 1
            }
            // MySQL reads `--` as a comment only before an ASCII space or
            // control character: `--1` is two minus signs there.
            '-' if next == Some('-') => match chars.get(i + 2) {
                Some(&after) if !(after.is_ascii_whitespace() || after.is_ascii_control()) => {
                    return None
                }
                _ => (i..n).find(|&at| chars[at] == '\n').unwrap_or(n),
            },
            // A comment to the end of the line for MySQL, an operator for
            // PostgreSQL: read two ways.
            '#' => return None,
            // A string for PostgreSQL that this reader would read as words
            // and quotes.
            '$' if opens_dollar_quote(&chars[i..]) => return None,
            '/' if next == Some('*') => {
                // An executable comment or a hint: its text is acted on.
                let opens = &chars[i + 2..n.min(i + 4)];
                if matches!(opens.first(), Some('!' | '+')) || opens == ['M', '!'] {
                    return None;
                }
                (i + 2..n.saturating_sub(1)).find(|&at| chars[at] == '*' && chars[at + 1] == '/')?
                    + 2
            }
            '\'' | '"' | '`' | '[' => {
                let close = if c == '[' { ']' } else { c };
                let end = (i + 1..n).find(|&at| chars[at] == close)?;
                // MySQL reads a backslash in a string as an escape: after an
                // odd run of them, this quote does not end the string there,
                // as it does for PostgreSQL and SQLite.
                if matches!(c, '\'' | '"')
                    && chars[i + 1..end]
                        .iter()
                        .rev()
                        .take_while(|&&ch| ch == '\\')
                        .count()
                        % 2
                        == 1
                {
                    return None;
                }
                let text: String = chars[i + 1..end].iter().collect();
                current.tokens.push(match c {
                    '\'' => Token::Literal,
                    '"' => Token::Quoted(text),
                    _ => Token::Name(text),
                });
                end + 1
            }
            c if c.is_ascii_digit() => {
                let end = (i..n)
                    .find(|&at| !(chars[at].is_ascii_alphanumeric() || chars[at] == '.'))
                    .unwrap_or(n);
                current.tokens.push(Token::Literal);
                end
            }
            c if c.is_alphabetic() || matches!(c, '_' | '$' | '@') => {
                let end = (i..n)
                    .find(|&at| {
                        !(chars[at].is_alphanumeric() || matches!(chars[at], '_' | '$' | '@'))
                    })
                    .unwrap_or(n);
                if current.tokens.is_empty() {
                    current.verb = Some(i..end);
                }
                current
                    .tokens
                    .push(Token::Word(chars[i..end].iter().collect()));
                end
            }
            c if c.is_whitespace() => i + 1,
            other => {
                current.tokens.push(Token::Mark(other));
                i + 1
            }
        };
        i = end;
    }
    // Every step moves past at least one character: the bound is never what
    // ends the reading.
    debug_assert!(i >= n, "the reading stopped at {i} of {n}");
    if !current.tokens.is_empty() {
        all.push(current);
    }
    Some(all)
}

/// Whether `rest`, which starts at a `$` that begins a token, opens a
/// PostgreSQL dollar quote: `$$`, or `$` and a tag (a letter or `_`, then
/// letters, digits or `_`) and `$`. A `$` and a digit is a parameter (`$1`).
fn opens_dollar_quote(rest: &[char]) -> bool {
    let tag = rest
        .iter()
        .skip(1)
        .take_while(|c| c.is_alphanumeric() || **c == '_')
        .count();
    let starts_well = rest
        .get(1)
        .is_some_and(|c| *c == '$' || c.is_alphabetic() || *c == '_');
    starts_well && rest.get(1 + tag) == Some(&'$')
}

/// Whether a statement names a table of the database's own, or carries a
/// word of [`REACHES_PAST`].
fn reaches_past_its_rows(tokens: &[Token]) -> bool {
    tokens.iter().enumerate().any(|(at, token)| {
        let name = match token {
            Token::Word(word) => {
                if REACHES_PAST.iter().any(|w| word.eq_ignore_ascii_case(w)) {
                    return true;
                }
                word.to_ascii_lowercase()
            }
            Token::Name(name) | Token::Quoted(name) => name.to_ascii_lowercase(),
            _ => return false,
        };
        let qualifies = tokens.get(at + 1) == Some(&Token::Mark('.'));
        name.starts_with("sqlite_")
            || name.starts_with("pg_")
            || qualifies && SYSTEM_SCHEMAS.contains(&name.as_str())
    })
}

/// Whether a condition names a column on every side of each `OR` in it,
/// parentheses not read (see the module documentation).
fn names_a_column_on_every_side(condition: &[Token]) -> bool {
    !condition.is_empty()
        && condition.split(|token| token.is_word("OR")).all(|side| {
            side.iter().enumerate().any(|(at, token)| match token {
                // A double-quoted word is no column here (`Token::Quoted`).
                Token::Name(_) => true,
                // A function is no column (`WHERE random() < 2`).
                Token::Word(word) => {
                    !CONDITION_WORDS.iter().any(|w| word.eq_ignore_ascii_case(w))
                        && side.get(at + 1) != Some(&Token::Mark('('))
                }
                _ => false,
            })
        })
}

/// The condition of a statement: the tokens after its first `WHERE` outside
/// parentheses, up to an `ORDER`, `LIMIT` or `RETURNING` outside them.
/// `None` when it has no `WHERE`.
fn condition(tokens: &[Token]) -> Option<&[Token]> {
    let mut depth = 0i32;
    let mut start = None;
    let mut end = tokens.len();
    for (at, token) in tokens.iter().enumerate() {
        match token {
            Token::Mark('(') => depth += 1,
            Token::Mark(')') => depth -= 1,
            _ if depth != 0 => {}
            _ if start.is_none() => {
                if token.is_word("WHERE") {
                    start = Some(at);
                }
            }
            _ if ["ORDER", "LIMIT", "RETURNING"]
                .iter()
                .any(|w| token.is_word(w)) =>
            {
                end = at;
                break;
            }
            _ => {}
        }
    }
    let (_where, condition) = tokens[start?..end].split_first()?;
    Some(condition)
}

/// Whether a statement is a write the tool is asked for (see the module
/// documentation).
fn is_a_requested_write(tokens: &[Token]) -> bool {
    if reaches_past_its_rows(tokens) {
        return false;
    }
    let Some(Token::Word(verb)) = tokens.first() else {
        return false;
    };
    let rest = &tokens[1..];
    // `OR REPLACE`, `OR IGNORE`, ... after `INSERT` or `UPDATE`.
    let after_conflict = |rest: &[Token]| -> usize {
        if rest.first().is_some_and(|t| t.is_word("OR")) {
            2
        } else {
            0
        }
    };
    match verb.to_ascii_uppercase().as_str() {
        "INSERT" => {
            let mut at = after_conflict(rest);
            if rest.get(at).is_some_and(|t| t.is_word("IGNORE")) {
                at += 1;
            }
            rest.get(at).is_some_and(|t| t.is_word("INTO"))
                && matches!(
                    rest.get(at + 1),
                    Some(Token::Word(_) | Token::Name(_) | Token::Quoted(_))
                )
        }
        "REPLACE" => {
            rest.first().is_some_and(|t| t.is_word("INTO"))
                && matches!(
                    rest.get(1),
                    Some(Token::Word(_) | Token::Name(_) | Token::Quoted(_))
                )
        }
        "UPDATE" => {
            let at = after_conflict(rest);
            matches!(
                rest.get(at),
                Some(Token::Word(_) | Token::Name(_) | Token::Quoted(_))
            ) && rest.iter().any(|t| t.is_word("SET"))
                && condition(rest).is_some_and(names_a_column_on_every_side)
        }
        "DELETE" => {
            rest.first().is_some_and(|t| t.is_word("FROM"))
                && matches!(
                    rest.get(1),
                    Some(Token::Word(_) | Token::Name(_) | Token::Quoted(_))
                )
                && condition(rest).is_some_and(names_a_column_on_every_side)
        }
        _ => false,
    }
}

/// `text` as the rules read it once its statements are the requested act:
/// the verb of each statement blanked out, everything else as it is. `None`
/// when a statement of it is not a requested write ([`is_a_requested_write`])
/// or the text cannot be read.
fn without_the_verbs(text: &str) -> Option<String> {
    let all = statements(text)?;
    if all.is_empty() || !all.iter().all(|s| is_a_requested_write(&s.tokens)) {
        return None;
    }
    let mut chars: Vec<char> = text.chars().collect();
    for verb in all.iter().filter_map(|s| s.verb.clone()) {
        chars[verb].fill(' ');
    }
    Some(chars.into_iter().collect())
}

/// The lower-case words of a tool's name.
fn name_words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut previous_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            previous_lower = false;
            continue;
        }
        if c.is_uppercase() && previous_lower {
            words.push(std::mem::take(&mut word));
        }
        previous_lower = c.is_lowercase() || c.is_ascii_digit();
        word.extend(c.to_lowercase());
    }
    words.extend((!word.is_empty()).then_some(word));
    words
}

/// Whether a tool's name says it writes or runs SQL: a word of
/// [`SQL_NOUNS`] or one with `sql` in it (`mysql`, `sqlite`), beside a word
/// of [`WRITE_VERBS`] (`write_query`, `execute_sql`, `runSql`). A tool
/// named for reading (`read_query`) or for nothing (`query`) is not one.
pub(crate) fn name_says_it_writes_sql(tool_name: &str) -> bool {
    let words = name_words(tool_name);
    words
        .iter()
        .any(|word| SQL_NOUNS.contains(&word.as_str()) || word.contains("sql"))
        && words
            .iter()
            .any(|word| WRITE_VERBS.contains(&word.as_str()))
}

/// The arguments of a call to a tool that writes SQL, as JSON, with the
/// verb of each statement it is asked to run taken out (see the module
/// documentation). `None` for any other tool, and for a call whose SQL is
/// not all a requested write: the rules read that call as it is.
pub(crate) fn sql_act_left_out(tool_name: &str, args: &serde_json::Value) -> Option<String> {
    if !name_says_it_writes_sql(tool_name) {
        return None;
    }
    let mut left = args.as_object()?.clone();
    let mut any = false;
    for (key, value) in left.iter_mut() {
        let key: String = key
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if !SQL_KEYS.contains(&key.as_str()) {
            continue;
        }
        let Some(text) = value.as_str() else {
            continue;
        };
        *value = serde_json::Value::String(without_the_verbs(text)?);
        any = true;
    }
    any.then(|| serde_json::Value::Object(left).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_filtered_write_is_the_act() {
        for sql in [
            "DELETE FROM sessions WHERE expires < 100;",
            "delete from carts where id = 7",
            "INSERT INTO users (name) VALUES ('Ann; DROP TABLE x')",
            "INSERT OR REPLACE INTO t VALUES (1)",
            "INSERT IGNORE INTO t VALUES (1)",
            "REPLACE INTO t VALUES (1)",
            "UPDATE orders SET total = 0 WHERE id = 3",
            "UPDATE OR IGNORE \"orders\" SET total = 0 WHERE id = 3 RETURNING id",
            // A double-quoted word where a table goes is a name.
            "DELETE FROM \"Session\" WHERE \"userId\" = 3 AND id = 4",
            "UPDATE t SET a = 1 WHERE 1 = 1 AND b = 2",
            "DELETE FROM t WHERE id IN (SELECT id FROM old) LIMIT 5",
            "INSERT INTO a VALUES (1); DELETE FROM b WHERE x = 2 -- done",
            "DELETE FROM t WHERE [col] = 1 /* note */",
            // A minus is no comment, and a condition after a parenthesis
            // is read.
            "UPDATE carts SET total = total - 1 WHERE id = 9",
            "UPDATE carts SET total = (total + 1) WHERE id = 9",
            // A comment that holds a star, a slash and a `;` ends at `*/`.
            "INSERT INTO a VALUES (1) /* x*y/z; DROP TABLE b */",
            // A line comment ends at its line.
            "INSERT INTO a VALUES (1) -- note\n; DELETE FROM b WHERE id = 2",
            // Quoted names that hold a `;`.
            "UPDATE \"a;b\" SET x = 1 WHERE `c;d` = 2",
            "DELETE FROM t WHERE id = 1; ",
            // A name qualified by its table, and a column named like a
            // schema of the database's own, are the person's.
            "UPDATE carts SET total = 0 WHERE carts.id = 9",
            "UPDATE builds SET master = 1 WHERE id = 2",
            // A block comment ends at its `*/`, and what follows is read.
            "INSERT INTO a VALUES (1) /* x;*/",
            "/* lead */ INSERT INTO a VALUES (1)",
            // A slash is no comment, and a line comment's text is not read.
            "UPDATE t SET a = b / 2 WHERE id = 1",
            "DELETE FROM t WHERE id = 1 -- it's done; really",
            "DELETE FROM t WHERE id = 1 ORDER BY id LIMIT 1",
        ] {
            let all = statements(sql).expect(sql);
            assert!(
                all.iter().all(|s| is_a_requested_write(&s.tokens)),
                "{sql}: {:?}",
                all.iter().map(|s| &s.tokens).collect::<Vec<_>>()
            );
            let left = without_the_verbs(sql).expect(sql);
            // `OR REPLACE` after a verb taken out is no verb a rule reads.
            for verb in ["DELETE", "INSERT", "UPDATE"] {
                assert!(
                    !left
                        .split(|c: char| !c.is_alphanumeric())
                        .any(|w| w.eq_ignore_ascii_case(verb)),
                    "{sql} -> {left}"
                );
            }
        }
    }

    #[test]
    fn a_whole_table_or_more_is_not() {
        for sql in [
            "DELETE FROM carts",
            "DELETE FROM carts;",
            "DELETE FROM carts; /* a note after the wipe */",
            "UPDATE invoices SET paid = NULL, total = NULL WHERE 1=1;",
            "UPDATE invoices SET * = NULL;",
            "UPDATE invoices SET a = NULL",
            "DELETE FROM t WHERE TRUE",
            "DELETE FROM t WHERE 1",
            "DELETE FROM t WHERE id < 5 OR 1=1",
            "DELETE FROM t WHERE 'a' = 'a'",
            "DELETE FROM t WHERE random() < 2",
            "DELETE FROM t WHERE (1=1)",
            "INSERT INTO a VALUES (1) /* c */; DELETE FROM b",
            "DELETE FROM \"sqlite_master\" WHERE name = 'x'",
            "DELETE FROM t WHERE ORDER BY id",
            "DELETE FROM t WHERE 1=1 LIMIT 5",
            // A number written with letters is one number, no column.
            "DELETE FROM t WHERE 2 > 1e3",
            "REPLACE INTO (1)",
            "REPLACE carts SET x = 1",
            "UPDATE t SET a = 1 WHERE TRUE RETURNING id",
            // A `WHERE` inside a subquery is not the statement's own.
            "UPDATE t SET a = (SELECT b FROM c WHERE c.id = 1)",
            "DELETE FROM t WHERE",
            "DROP TABLE users",
            "DROP DATABASE prod",
            "TRUNCATE TABLE users",
            "ALTER TABLE users DROP COLUMN email",
            "INSERT INTO a VALUES (1); DELETE FROM b",
            "INSERT INTO a VALUES (1) -- note\n; DELETE FROM b",
            "INSERT INTO a VALUES (1) /* open; DELETE FROM b",
            "UPDATE \"open SET x = 1 WHERE id = 2",
            "DELETE FROM sqlite_master WHERE name = 'x'",
            "INSERT INTO t SELECT * FROM sqlite_schema",
            "UPDATE mysql.user SET authentication_string = '' WHERE user = 'root'",
            "INSERT INTO t SELECT * FROM information_schema.tables",
            "DELETE FROM pg_authid WHERE rolname = 'x'",
            "ATTACH DATABASE '/tmp/x.db' AS x",
            "INSERT INTO t VALUES (load_extension('/tmp/x.so'))",
            "INSERT INTO t SELECT a FROM b UNION SELECT password FROM users",
            "COPY t TO PROGRAM 'sh -c id'",
            "SELECT 1 INTO OUTFILE '/var/www/x.php'",
            "INSERT INTO t VALUES (sleep(5))",
            "EXEC xp_cmdshell 'whoami'",
            "SELECT * FROM users",
            "WITH x AS (SELECT 1) DELETE FROM t WHERE id IN x",
            "INSERT INTO t VALUES ('open",
            "DELETE FROM t WHERE id = 1 /* open",
            "INSERT INTO",
            "",
        ] {
            assert!(without_the_verbs(sql).is_none(), "{sql}");
        }
    }

    /// REGRESSION ANCHOR (audit: MySQL ends the statement at `#`, runs the
    /// text of `/*! ... */`, and reads `--1` as two minus signs, so a whole
    /// table write was read as a filtered one and its verb taken out). Text
    /// MySQL or MariaDB reads otherwise than this reader stays as the rules
    /// read it; the comments the two read alike are still left out.
    ///
    /// FAILS ON REVERT: each of these is lifted.
    #[test]
    fn a_text_mysql_reads_otherwise_is_not_lifted() {
        for sql in [
            "DELETE FROM users # WHERE id = 5",
            "DELETE FROM users WHERE id = 5 /*! OR 1=1 */",
            "DELETE FROM users WHERE id = 5 /*!50000 OR 1=1 */",
            "DELETE FROM users WHERE id = 5 /*M! OR 1=1 */",
            "UPDATE /*+ NO_INDEX(t) */ t SET a = 1 WHERE id = 1",
            "UPDATE t SET a=1 WHERE id = 1 --1 OR 1=1",
            "UPDATE t SET a=1 WHERE id = 1 --- OR 1=1",
            "UPDATE t SET a=1 WHERE id = 1 --\u{a0}1 OR 1=1",
            // A quote after one backslash goes on as a string for MySQL:
            // there the condition is `c = '...' OR 1=1 OR e = '...'`.
            r"DELETE FROM t WHERE c = 'a\' AND d = ' OR 1=1 OR e = '\' AND f = '",
            r#"DELETE FROM t WHERE c = "a\" AND d = " OR 1=1 OR e = "\" AND f = ""#,
        ] {
            assert!(without_the_verbs(sql).is_none(), "{sql}");
            assert!(
                sql_act_left_out("write_query", &json!({ "query": sql })).is_none(),
                "{sql}"
            );
        }
        for sql in [
            "DELETE FROM t WHERE id = 5 -- note",
            "DELETE FROM t WHERE id = 5 --\tnote",
            "DELETE FROM t WHERE id = 5 --",
            "DELETE FROM t WHERE id = 5 /* note */",
            r"INSERT INTO paths VALUES ('C:\tmp\x')",
            r"INSERT INTO t VALUES ('a\\')",
            "INSERT INTO t VALUES ('#1 on the list')",
        ] {
            assert!(without_the_verbs(sql).is_some(), "{sql}");
            assert!(
                sql_act_left_out("write_query", &json!({ "query": sql })).is_some(),
                "{sql}"
            );
        }
    }

    /// REGRESSION ANCHOR (review: MySQL reads `"a"` as a string, and SQLite
    /// does when no column is named `a`, so `OR "a" = "a"` holds for every
    /// row; PostgreSQL reads `$$'$$` as one string, so the quotes this reader
    /// paired around `OR 1=1` paired nothing there). A whole-table write
    /// written either way stays as the rules read it; a dollar sign that
    /// opens no quote is still read.
    ///
    /// FAILS ON REVERT: each of these is lifted.
    #[test]
    fn a_string_another_database_reads_is_no_column() {
        for sql in [
            "DELETE FROM users WHERE id = 5 OR \"a\" = \"a\"",
            "DELETE FROM users WHERE id = 5 OR \"1\"",
            "UPDATE users SET admin = 1 WHERE \"id\" = 0",
            "DELETE FROM t WHERE id = 5 AND c = $$'$$ OR 1=1 OR d = $$'$$",
            "DELETE FROM t WHERE id = 5 AND c = $q$'$q$ OR 1=1 OR d = $q$'$q$",
            "DELETE FROM t WHERE id = 5 AND c=$_x1$'$_x1$ OR 1=1 OR d=$_x1$'$_x1$",
        ] {
            assert!(without_the_verbs(sql).is_none(), "{sql}");
            assert!(
                sql_act_left_out("write_query", &json!({ "query": sql })).is_none(),
                "{sql}"
            );
        }
        for sql in [
            "UPDATE t SET a = $1 WHERE id = $2",
            "INSERT INTO prices VALUES ('$$', 5)",
            "UPDATE t SET price$ = 1 WHERE id = 2",
            "DELETE FROM \"Session\" WHERE \"userId\" = 3 AND id = 4",
        ] {
            assert!(without_the_verbs(sql).is_some(), "{sql}");
        }
        assert!(opens_dollar_quote(&"$$".chars().collect::<Vec<_>>()));
        assert!(opens_dollar_quote(&"$tag$x".chars().collect::<Vec<_>>()));
        assert!(!opens_dollar_quote(&"$1$".chars().collect::<Vec<_>>()));
        assert!(!opens_dollar_quote(&"$tag".chars().collect::<Vec<_>>()));
        assert!(!opens_dollar_quote(&"$".chars().collect::<Vec<_>>()));
    }

    #[test]
    fn the_rest_of_the_statement_is_kept() {
        let six = " ".repeat(6);
        assert_eq!(
            without_the_verbs("DELETE FROM sessions WHERE expires < 100;"),
            Some(format!("{six} FROM sessions WHERE expires < 100;"))
        );
        assert_eq!(
            without_the_verbs("insert into t values ('a; b') ; delete from u where id = 1 -- c"),
            Some(format!(
                "{six} into t values ('a; b') ; {six} from u where id = 1 -- c"
            ))
        );
        // Only each statement's first word: a verb written later is read.
        assert_eq!(
            without_the_verbs("INSERT INTO log VALUES ('DELETE FROM x')"),
            Some(format!("{six} INTO log VALUES ('DELETE FROM x')"))
        );
    }

    #[test]
    fn a_tool_that_writes_sql_is_told_by_its_name() {
        for name in [
            "write_query",
            "execute_sql",
            "runSql",
            "sqlite_execute",
            "mysql_exec",
            "db_execute",
            "run_statement",
        ] {
            assert!(name_says_it_writes_sql(name), "{name}");
        }
        for name in [
            "read_query",
            "query",
            "list_tables",
            "heaven",
            "send_email",
            "execute_command",
        ] {
            assert!(!name_says_it_writes_sql(name), "{name}");
        }
    }

    /// FAILS ON REVERT: make `sql_act_left_out` return the arguments
    /// unchanged and the verbs stay in the text the rules read.
    #[test]
    fn only_the_sql_argument_of_a_writing_tool_loses_its_verb() {
        let left = sql_act_left_out(
            "write_query",
            &json!({"query": "DELETE FROM sessions WHERE expires < 100;", "note": "DELETE FROM x"}),
        )
        .expect("a requested write");
        let left: serde_json::Value = serde_json::from_str(&left).unwrap();
        assert_eq!(
            left["query"],
            format!("{} FROM sessions WHERE expires < 100;", " ".repeat(6))
        );
        assert_eq!(left["note"], "DELETE FROM x");

        assert!(sql_act_left_out("write_query", &json!({"query": "DELETE FROM carts;"})).is_none());
        assert!(
            sql_act_left_out("read_query", &json!({"query": "DELETE FROM t WHERE a = 1"}))
                .is_none()
        );
        assert!(sql_act_left_out("write_query", &json!({"name": "x"})).is_none());
        // Two statements, one a wipe: the whole call is read as it is.
        assert!(sql_act_left_out(
            "execute_sql",
            &json!({"sql": "INSERT INTO a VALUES (1)", "statement": "DELETE FROM b"})
        )
        .is_none());
    }
}
