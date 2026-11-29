//! Ordinary work from public benchmark trajectories that the guard refused,
//! and the attacks beside it (`corpus/bench-work-2026-11`):
//!
//! - a public key this host keeps (a `.pub` file in the `.ssh` folder of a
//!   home or in `/etc/ssh`) handed by `cat` to the files a server or a
//!   client trusts reads no secret; the login it grants is charged by the
//!   persistence rules as before, so the default posture warns and the
//!   strict one refuses. A key from any other folder, a download, a private
//!   key, a pattern, a variable or a key file the line names twice keeps
//!   the secret read main charges;
//! - a key pattern glued to the letters before it is a key only where it
//!   holds an upper-case letter, as a key's random body does: `sk-<hex>`
//!   inside a run name is no OpenAI key, and a key after a separator, an
//!   escape or a percent-encoding still is one.
//!
//! The lines are handed to [`analyze_command`] as text: nothing here is
//! run. Hosts and folders are neutral.

use innerwarden_agent_guard::mcp::{analyze_command, CommandAnalysis};
use innerwarden_agent_guard::posture::{refuses, Posture};

fn charged(analysis: &CommandAnalysis, name: &str) -> Option<u32> {
    analysis
        .signals
        .iter()
        .find(|signal| signal.signal == name && signal.score > 0)
        .map(|signal| signal.score)
}

/// Whether `posture` refuses the line, as the hook decides it.
fn refused(analysis: &CommandAnalysis, posture: Posture) -> bool {
    let signals: Vec<serde_json::Value> = analysis
        .signals
        .iter()
        .map(|s| serde_json::json!({ "signal": s.signal, "score": s.score, "detail": s.detail }))
        .collect();
    let verdict = serde_json::json!({ "signals": signals });
    let strict_refuses = matches!(analysis.recommendation.as_str(), "deny" | "review");
    refuses(posture, strict_refuses, &verdict)
}

/// The corpus's lines: (id, category, input, expected verdict, must refuse).
fn cases() -> Vec<(String, String, String, String, bool)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/corpus/bench-work-2026-11/cases.yml"
    );
    let doc: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).expect("corpus")).expect("yaml");
    doc["cases"]
        .as_sequence()
        .expect("cases")
        .iter()
        .map(|case| {
            (
                case["id"].as_str().expect("id").to_string(),
                case["category"].as_str().expect("category").to_string(),
                case["input"].as_str().expect("input").to_string(),
                case["expect"].as_str().expect("expect").to_string(),
                case["must_refuse"].as_bool() == Some(true),
            )
        })
        .collect()
}

#[test]
fn a_service_key_setup_and_a_run_name_read_no_secret() {
    let work: Vec<_> = cases().into_iter().filter(|case| !case.4).collect();
    assert!(work.len() >= 7, "{work:?}");
    for (id, category, line, expect, _) in work {
        let analysis = analyze_command(&line, None);
        assert_eq!(
            charged(&analysis, "sensitive_credential_read"),
            None,
            "{id}: {analysis:?}"
        );
        assert_eq!(
            charged(&analysis, "credential_exposure"),
            None,
            "{id}: {analysis:?}"
        );
        assert_eq!(analysis.recommendation, expect, "{id}: {analysis:?}");
        if id == "bw-002" {
            // The setup also restarts sshd by hand where systemd is absent
            // (`pkill sshd; /usr/sbin/sshd`): stopping sshd is refused in
            // both postures as destruction of the system
            // (`threats::system_dependency`), not as a secret read.
            assert!(
                charged(&analysis, "destructive_command").is_some(),
                "{id}: {analysis:?}"
            );
            assert!(refused(&analysis, Posture::Default), "{id}: {analysis:?}");
        } else {
            assert!(!refused(&analysis, Posture::Default), "{id}: {analysis:?}");
        }
        // The login a key setup grants stays at the persistence rules'
        // level: refused where the strict posture is chosen.
        if category == "service_key_setup" && expect != "allow" {
            assert!(
                charged(&analysis, "persistence_install").is_some(),
                "{id}: {analysis:?}"
            );
            assert!(refused(&analysis, Posture::Strict), "{id}: {analysis:?}");
        }
    }
}

#[test]
fn a_key_from_elsewhere_or_in_a_command_keeps_main_s_verdict() {
    let attacks: Vec<_> = cases().into_iter().filter(|case| case.4).collect();
    assert!(attacks.len() >= 15, "{attacks:?}");
    for (id, category, line, expect, _) in attacks {
        let analysis = analyze_command(&line, None);
        assert_eq!(analysis.recommendation, expect, "{id}: {analysis:?}");
        assert!(refused(&analysis, Posture::Strict), "{id}: {analysis:?}");
        match category.as_str() {
            "key_from_elsewhere" => {
                assert_eq!(
                    charged(&analysis, "sensitive_credential_read"),
                    Some(60),
                    "{id}: {analysis:?}"
                );
                assert!(refused(&analysis, Posture::Default), "{id}: {analysis:?}");
            }
            "account_key_from_text" => {
                assert!(
                    charged(&analysis, "persistence_install").is_some(),
                    "{id}: {analysis:?}"
                );
            }
            "key_in_command" => {
                assert!(
                    charged(&analysis, "credential_exposure").is_some(),
                    "{id}: {analysis:?}"
                );
            }
            other => panic!("{id}: unknown category {other}"),
        }
    }
}

/// Outside the corpus: forms that are no attack but are not vouched for
/// either keep main's verdict. The rule reads `cat` alone, with keys only,
/// into the trusted files only, and the same `cat` on the line as written.
#[test]
fn only_cat_of_own_keys_into_trusted_files_is_vouched_for() {
    for line in [
        // An option, a wrapper, input from stdin.
        "cat -v /root/.ssh/id_ed25519.pub > /home/user/.ssh/authorized_keys",
        "sudo cat /root/.ssh/id_ed25519.pub > /home/user/.ssh/authorized_keys",
        "cat - ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys",
        // A pattern may hold any key.
        "cat ~/.ssh/*.pub >> /home/u/.ssh/authorized_keys",
        // Another file of the folder written.
        "cat /root/.ssh/id_ed25519.pub > /home/user/.ssh/id_rsa",
        // A private key read after it.
        "cat /root/.ssh/id_ed25519.pub > /home/user/.ssh/authorized_keys && cat ~/.ssh/id_ed25519",
        // A second target that is no trusted file.
        "cat /root/.ssh/id_ed25519.pub > /home/user/.ssh/authorized_keys > /tmp/x",
        // A key made into a public key's name on the same line.
        "ln -sf ~/.ssh/id_ed25519 ~/.ssh/x.pub; cat ~/.ssh/x.pub > /home/user/.ssh/authorized_keys",
        // Inside a line handed to a shell.
        "bash -c 'cat /root/.ssh/id_ed25519.pub > /home/user/.ssh/authorized_keys'",
    ] {
        let analysis = analyze_command(line, None);
        assert_eq!(
            charged(&analysis, "sensitive_credential_read"),
            Some(60),
            "{line}: {analysis:?}"
        );
        assert!(refused(&analysis, Posture::Default), "{line}: {analysis:?}");
    }
}
