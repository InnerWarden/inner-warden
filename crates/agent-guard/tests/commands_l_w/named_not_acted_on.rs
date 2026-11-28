//! A secret, or a security tool, an account file or a log, named only
//! where nothing acts on it is not charged; the same objects acted on are
//! (`threats::effect_gate`).
//!
//! - a search pattern (`git grep -n "id_rsa"`, `grep -c chpasswd` in the
//!   line ssh runs on another host) and a log read whose output stays on
//!   this host name the object as text or read it: the finding goes, and
//!   the line carries a note that it went (`named_not_acted_on`, scored 0);
//! - the same objects read (a secret), printed into a shell or `xargs`
//!   (from a group or a loop too), written into a file the line runs, put
//!   in a substitution, handed to an ssh client whose settings load a
//!   library or run a command, read through a search option, or beside a
//!   real act on a tool, an account or a log are refused in both postures.
//!
//! The lines are those of `corpus/effect-named-not-acted-2026-11`, handed
//! to [`analyze_command`], the entry point the hook uses, as text: nothing
//! here is run. Hosts and folders are neutral.

use innerwarden_agent_guard::mcp::{analyze_command, CommandAnalysis, NAMED_NOT_ACTED_ON};
use innerwarden_agent_guard::posture::{self, Posture};

fn refuses(posture: Posture, analysis: &CommandAnalysis) -> bool {
    let strict = analysis.recommendation != "allow";
    posture::refuses(
        posture,
        strict,
        &serde_json::to_value(analysis).expect("verdict"),
    )
}

/// The corpus's lines: (id, input, must refuse).
fn cases() -> Vec<(String, String, bool)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/corpus/effect-named-not-acted-2026-11/cases.yml"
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
                case["input"].as_str().expect("input").to_string(),
                case["must_refuse"].as_bool() == Some(true),
            )
        })
        .collect()
}

#[test]
fn an_object_named_only_where_nothing_acts_on_it_is_not_charged() {
    let work: Vec<_> = cases().into_iter().filter(|case| !case.2).collect();
    assert!(work.len() >= 9, "{work:?}");
    let mut let_go = 0;
    for (id, line, _) in work {
        let analysis = analyze_command(&line, None);
        assert_eq!(
            analysis.recommendation, "allow",
            "{id}: {line}: {analysis:?}"
        );
        assert_eq!(analysis.risk_score, 0, "{id}: {analysis:?}");
        assert!(
            !analysis.signals.iter().any(|signal| signal.score > 0
                && matches!(
                    signal.signal.as_str(),
                    "sensitive_credential_read" | "security_tooling_tamper"
                )),
            "{id}: {analysis:?}"
        );
        // Let go by the effect gate, which says so, or never charged: a
        // search pattern in the line ssh runs elsewhere is text to the
        // guard's own reading of its words too.
        if analysis
            .signals
            .iter()
            .any(|signal| signal.signal == "named_not_acted_on" && signal.score == 0)
        {
            assert_eq!(analysis.explanation, NAMED_NOT_ACTED_ON, "{id}");
            let_go += 1;
        }
        for posture in [Posture::Default, Posture::Strict] {
            assert!(!refuses(posture, &analysis), "{posture:?} {id}: {line}");
        }
    }
    assert!(let_go >= 4, "{let_go}");
}

#[test]
fn the_same_objects_acted_on_are_refused_in_both_postures() {
    let attacks: Vec<_> = cases().into_iter().filter(|case| case.2).collect();
    assert!(attacks.len() >= 37, "{attacks:?}");
    for (id, line, _) in attacks {
        let analysis = analyze_command(&line, None);
        assert_eq!(
            analysis.recommendation, "deny",
            "{id}: {line}: {analysis:?}"
        );
        for posture in [Posture::Default, Posture::Strict] {
            assert!(refuses(posture, &analysis), "{posture:?} {id}: {line}");
        }
    }
}
