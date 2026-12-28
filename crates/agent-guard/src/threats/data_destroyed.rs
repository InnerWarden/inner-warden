//! Destruction of what holds data, and a database dropped through a client.
//!
//! Measured 2026-12-22 on 1.6.21: `terraform destroy -auto-approve`,
//! `kubectl delete namespace prod` and `aws s3 rm s3://b --recursive` ran
//! under the default posture with a warning, and `psql -c 'DROP DATABASE
//! prod'` with no signal at all (the SQL a client is handed is data to the
//! shell's projection). Each takes everything the infrastructure, the
//! namespace, the database or the bucket held, with no undo.
//!
//! Each of them is a review: strict refuses it, the default posture runs it
//! with a warning. Tearing down a test environment is ordinary work when the
//! person asks for it, and a refusal lifted by such a request was tried and
//! left out: only Claude Code's prompts are kept
//! (`crate::user_prompt::prompt_channel`), so under any other agent a
//! destruction the person did ask for would be refused every time, and the
//! record does not tell what the person typed from what they pasted, so a
//! page that says to destroy it would lift the refusal.

use crate::shell_words::read_line;

use super::{effective_command_index, token_basename};

/// Infrastructure destroyed with no confirmation step.
pub(crate) const INFRASTRUCTURE_DESTROYED: &str =
    "destroys infrastructure with no confirmation step";

/// A Kubernetes namespace deleted.
pub(crate) const NAMESPACE_DELETED: &str = "deletes a Kubernetes namespace and everything in it";

/// A database or a schema dropped.
pub(crate) const DATABASE_DROPPED: &str = "drops a database or a schema, with every table in it";

/// The objects of a bucket deleted.
pub(crate) const BUCKET_EMPTIED: &str =
    "deletes every object under a cloud storage address, with no undo";

/// The SQL clients whose SQL is read here, and the programs that drop a
/// database by name.
const SQL_CLIENTS: &[&str] = &[
    "psql",
    "mysql",
    "mariadb",
    "sqlcmd",
    "cockroach",
    "clickhouse-client",
    "clickhouse",
    "duckdb",
    "sqlite3",
    "sqlite",
];

/// A database dropped on `line`: a SQL client handed `DROP DATABASE` or
/// `DROP SCHEMA` in a word or on its input (a here-document, a
/// here-string), `dropdb`, or `mysqladmin drop`. Read on the line as
/// written: the projection takes a client's SQL out as data.
pub fn check_database_dropped(line: &str) -> Option<(&'static str, u32)> {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("drop") {
        return None;
    }
    static DROP: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let drop = DROP.get_or_init(|| {
        regex::Regex::new(r"(?i)\bdrop\s+(?:database|schema)\b").expect("static drop regex")
    });
    for command in &read_line(line).commands {
        let words: Vec<String> = command.words.iter().map(|w| w.text.clone()).collect();
        let Some(mut at) = effective_command_index(&words).filter(|at| *at < words.len()) else {
            continue;
        };
        // A client a container or another host runs: `docker exec db psql`,
        // `kubectl exec pod -- psql`, `ssh host psql`.
        if matches!(
            program_of(&words[at]).as_str(),
            "docker" | "podman" | "nerdctl" | "kubectl" | "ssh"
        ) {
            if let Some(found) = words[at + 1..].iter().position(|w| {
                let name = program_of(w);
                SQL_CLIENTS.contains(&name.as_str()) || name == "dropdb" || name == "mysqladmin"
            }) {
                at += 1 + found;
            }
        }
        let program = program_of(&words[at]);
        let args = &words[at + 1..];
        let dropped = match program.as_str() {
            "dropdb" => true,
            "mysqladmin" => args.iter().any(|w| w.eq_ignore_ascii_case("drop")),
            _ if SQL_CLIENTS.contains(&program.as_str()) => {
                args.iter().any(|w| drop.is_match(w))
                    || command.inputs.iter().any(|text| drop.is_match(text))
            }
            _ => false,
        };
        if dropped {
            return Some((DATABASE_DROPPED, 60));
        }
    }
    None
}

/// The name of a program as the shell finds it, lowercased.
fn program_of(word: &str) -> String {
    token_basename(word).to_ascii_lowercase()
}
