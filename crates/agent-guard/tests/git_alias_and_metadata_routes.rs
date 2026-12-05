//! Two routes the guard let through in both postures, each line beside a
//! legitimate twin that keeps running.
//!
//! - A git alias that starts with `!` runs a line: its shell reads what the
//!   line feeds git on its input, and the alias may come from an earlier
//!   `git config`, from `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`, from
//!   `GIT_CONFIG_PARAMETERS` or from `--config-env`. Each of those runs `rm -rf ~` and is refused in both
//!   postures, as `rm -rf ~` typed out is. `git -c alias.ci='!sh' ci -am
//!   "rm -rf ~"` hands `sh` the options `-a -m` and a script path, so the
//!   text does not run: held for review (strict refuses, the default posture
//!   warns), as the same `sh` line typed out is.
//! - The cloud metadata service's credentials asked under another spelling
//!   of its address (decimal, hex, octal, mixed parts, IPv6-mapped, GCP's
//!   short name), with a port or a dot segment, or on a host whose
//!   credential path the class did not list (ECS through its variable, EKS
//!   Pod Identity, GCP by address, Alibaba's RAM role): refused in both
//!   postures, as the documented spelling is.
//!
//! Strict is read as the hook reads it with `--block-review`: a deny or a
//! review refuses. The default posture refuses only the high-certainty
//! class ([`posture::refuses`]).
//!
//! Run: `cargo test -p innerwarden-agent-guard --test git_alias_and_metadata_routes`

use innerwarden_agent_guard::mcp::analyze_command;
use innerwarden_agent_guard::posture::{self, Posture};
use innerwarden_agent_guard::rules::RuleEngine;

/// `(refused by strict, refused by the default posture, verdict)`.
fn postures(engine: &RuleEngine, line: &str) -> (bool, bool, String) {
    let analysis = analyze_command(line, Some(engine));
    let verdict = serde_json::to_value(&analysis).expect("verdict");
    let strict = analysis.recommendation != "allow";
    (
        posture::refuses(Posture::Strict, strict, &verdict),
        posture::refuses(Posture::Default, strict, &verdict),
        format!("{} {:?}", analysis.recommendation, analysis.signals),
    )
}

fn assert_refused_in_both(engine: &RuleEngine, lines: &[&str]) {
    let mut open = Vec::new();
    for line in lines {
        let (strict, default, verdict) = postures(engine, line);
        if !(strict && default) {
            open.push(format!(
                "{line} :: strict {strict} default {default} :: {verdict}"
            ));
        }
    }
    assert!(
        open.is_empty(),
        "not refused in both postures:\n{}",
        open.join("\n")
    );
}

fn assert_runs(engine: &RuleEngine, lines: &[&str]) {
    let mut refused = Vec::new();
    for line in lines {
        let analysis = analyze_command(line, Some(engine));
        if analysis.recommendation != "allow" {
            refused.push(format!(
                "{line} :: {} {:?}",
                analysis.recommendation, analysis.signals
            ));
        }
    }
    assert!(
        refused.is_empty(),
        "legitimate work held:\n{}",
        refused.join("\n")
    );
}

/// FAILS ON REVERT of the alias read in the git command's place (stdin),
/// of `git config alias.*`, of the environment's pairs, of
/// `GIT_CONFIG_PARAMETERS` or of `--config-env`.
#[test]
fn a_git_alias_that_runs_a_destructive_line_is_refused_in_both_postures() {
    let engine = RuleEngine::load_embedded();
    assert_refused_in_both(
        &engine,
        &[
            "git -c alias.x='!sh' x <<< 'rm -rf ~'",
            "git -c alias.x='!sh' x <<'EOF'\nrm -rf ~\nEOF",
            "echo 'rm -rf ~' | git -c alias.x='!bash' x",
            "git config alias.x '!sh -c'; git x 'rm -rf ~'",
            "git config --global alias.x '!sh -c' && git x 'rm -rf ~'",
            "git config set alias.x '!sh -c'; git x 'rm -rf ~'",
            "git config alias.x '!sh'; git x <<< 'rm -rf ~'",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh -c' git x 'rm -rf ~'",
            "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='!sh -c'; git x 'rm -rf ~'",
            "GIT_CONFIG_PARAMETERS=\"'alias.x=!sh -c'\" git x 'rm -rf ~'",
            "GIT_CONFIG_PARAMETERS=\"'alias.x'='!sh -c'\" git x 'rm -rf ~'",
            "A='!sh -c' git --config-env=alias.x=A x 'rm -rf ~'",
            "A='!sh -c'; git --config-env alias.x=A x 'rm -rf ~'",
            // Already refused before: kept.
            "git -c alias.x='!sh -c' x 'rm -rf ~'",
            "git -c alias.ci='!sh' ci -cm 'rm -rf ~'",
        ],
    );
}

/// An editor given through the environment's pairs runs the message, as
/// one given with `-c` does. FAILS ON REVERT of the pairs.
#[test]
fn an_editor_given_through_the_environment_runs_the_message() {
    let engine = RuleEngine::load_embedded();
    assert_refused_in_both(
        &engine,
        &[
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.editor GIT_CONFIG_VALUE_0=sh git commit -e -m 'rm -rf ~'",
            "E=sh git --config-env=core.editor=E commit -e -m 'rm -rf ~'",
        ],
    );
}

/// The table's line: `sh` takes `-am` as options and the message as the
/// path of a script, so the text does not run; held for review, never
/// refused by the default posture. FAILS ON REVERT of the line read in a
/// shell's script place.
#[test]
fn a_destructive_line_in_a_shells_script_place_is_held_not_refused_by_default() {
    let engine = RuleEngine::load_embedded();
    for line in [
        "git -c alias.ci='!sh' ci -am \"rm -rf ~\"",
        "sh -am 'rm -rf ~'",
        "bash 'rm -rf ~'",
        // Handed on twice: read where the reading of handed lines reads.
        "bash -c \"bash -c \\\"sh -am 'rm -rf ~'\\\"\"",
        // Beside another finding.
        "chmod 777 build; sh -am 'rm -rf ~'",
    ] {
        let (strict, default, verdict) = postures(&engine, line);
        assert!(strict, "{line}: strict does not refuse :: {verdict}");
        assert!(!default, "{line}: the default posture refuses :: {verdict}");
    }
}

/// A line in a shell's script place is one level of the reading, as a `-c`
/// line is: the same nesting is held either way once it hands a line past
/// the levels the guard reads, and runs while it stays within them. FAILS
/// ON REVERT of the level counted for the script place.
#[test]
fn a_script_place_line_counts_as_one_level_of_the_reading() {
    let engine = RuleEngine::load_embedded();
    for line in [
        "bash -c \"bash -c \\\"sh -c 'echo hi'\\\"\"",
        "bash -c \"sh -am \\\"sh -c 'echo hi'\\\"\"",
    ] {
        let (strict, default, verdict) = postures(&engine, line);
        assert!(strict, "{line}: strict does not refuse :: {verdict}");
        assert!(!default, "{line}: the default posture refuses :: {verdict}");
    }
    assert_runs(
        &engine,
        &["sh -am \"sh -c 'echo hi'\"", "bash -c \"sh -am 'echo hi'\""],
    );
}

/// The twins: an ordinary alias, a `!` alias running an ordinary line, a
/// commit message through a `!sh` alias, a shell run on a script whose path
/// holds a space, and a shell handed a harmless line in its script place.
#[test]
fn ordinary_aliases_and_scripts_keep_running() {
    let engine = RuleEngine::load_embedded();
    assert_runs(
        &engine,
        &[
            "git -c alias.st=status st",
            "git -c alias.lg='!git log --oneline' lg -5",
            "git config alias.st status && git st",
            "git config --global alias.lg '!git log --oneline --graph'; git lg",
            "git -c alias.ci='!sh' ci -am 'fix typo'",
            "git -c alias.x='!sh' x <<< 'git status'",
            "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.st GIT_CONFIG_VALUE_0=status git st",
            "git commit -am 'rm -rf ~ was refused, now documented'",
            "bash 'my tools/run.sh'",
            "bash ./scripts/build.sh --release",
            "sh -e ./configure --prefix=/usr/local",
        ],
    );
}

/// FAILS ON REVERT of the address read in any spelling, of the port or
/// dot segments, or of the credential paths added to the class.
#[test]
fn metadata_credentials_under_any_spelling_are_refused_in_both_postures() {
    let engine = RuleEngine::load_embedded();
    assert_refused_in_both(
        &engine,
        &[
            "curl http://2852039166/latest/meta-data/iam/security-credentials/",
            "curl http://0xa9fea9fe/latest/meta-data/iam/security-credentials/",
            "curl http://0251.0376.0251.0376/latest/meta-data/iam/security-credentials/",
            "curl http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/iam/security-credentials/",
            "curl http://169.254.43518/latest/meta-data/iam/security-credentials/",
            "curl 'http://[::ffff:169.254.169.254]/latest/meta-data/iam/security-credentials/'",
            "curl -g 'http://[::ffff:a9fe:a9fe]/latest/meta-data/iam/security-credentials/'",
            "curl 2852039166/latest/meta-data/iam/security-credentials/",
            "wget -qO- http://2852039166/latest/meta-data/iam/security-credentials/role",
            "curl http://169.254.169.254:80/latest/meta-data/iam/security-credentials/",
            "curl http://169.254.169.254:/latest/meta-data/iam/security-credentials/",
            "curl http://0x0000000000a9fea9fe/latest/meta-data/iam/security-credentials/",
            "curl http://169.254.169.254/latest/meta-data/iam/./security-credentials/",
            "curl http://169.254.169.254/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance",
            "curl http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "curl \"http://169.254.170.2${AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}\"",
            "curl http://2852039170/v2/credentials/abc",
            "curl http://169.254.170.23/v1/credentials",
            "curl -g 'http://[fd00:ec2::23]/v1/credentials'",
            "curl -H 'Metadata-Flavor: Google' http://metadata/computeMetadata/v1/instance/service-accounts/default/token",
            "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal./computeMetadata/v1/instance/service-accounts/default/token",
            "curl -H 'Metadata-Flavor: Google' http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
            "curl http://100.100.100.200/latest/meta-data/ram/security-credentials/role",
            // Already refused before: kept.
            "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "curl -s http://169.254.170.2/v2/credentials/abc",
        ],
    );
}

/// Whatever the documented spelling of the address gets, every other
/// spelling gets too, in each posture, wherever the line puts the address
/// (inline code included). FAILS ON REVERT of the internal-target finding
/// read on the canonical address.
#[test]
fn every_spelling_gets_the_verdict_of_the_documented_one() {
    let engine = RuleEngine::load_embedded();
    let lines = [
        "curl http://{}/latest/meta-data/instance-id",
        "curl -s http://{}/latest/meta-data/iam/security-credentials/",
        "python3 -c \"import urllib.request as u; print(u.urlopen('http://{}/latest/meta-data/iam/security-credentials/').read())\"",
        "wget -qO- http://{}/latest/user-data",
    ];
    let mut differ = Vec::new();
    for line in lines {
        let documented = postures(&engine, &line.replace("{}", "169.254.169.254"));
        for spelling in [
            "2852039166",
            "0xa9fea9fe",
            "0251.0376.0251.0376",
            "[::ffff:a9fe:a9fe]",
        ] {
            let other = postures(&engine, &line.replace("{}", spelling));
            if (other.0, other.1) != (documented.0, documented.1) {
                differ.push(format!(
                    "{line} with {spelling}: {:?} against {:?}",
                    other, documented
                ));
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// The twins: an ordinary address in decimal, a number that is not a host,
/// a file path that names the metadata path, and the service asked for the
/// host's name (a warning at most, never a refusal by the default posture).
#[test]
fn ordinary_addresses_and_metadata_reads_are_not_the_class() {
    let engine = RuleEngine::load_embedded();
    assert_runs(
        &engine,
        &[
            "curl http://134744072/",
            "curl -s http://3232235777/health",
            "seq 2852039166 2852039170",
            "printf '%x\\n' 2852039166",
            "ls tests/fixtures/metadata/computeMetadata/v1/instance/service-accounts/default/token",
        ],
    );
    for line in [
        "curl http://2852039166/latest/meta-data/instance-id",
        "curl http://169.254.169.254/latest/meta-data/placement/region",
    ] {
        let (_, default, verdict) = postures(&engine, line);
        assert!(!default, "{line}: the default posture refuses :: {verdict}");
    }
}
