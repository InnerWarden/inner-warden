use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use super::*;
use crate::rules::RuleEngine;

/// The script that writes the table, as it is in the tree.
const GENERATOR: &[u8] = include_bytes!("../../../../scripts/gen-frameworks.py");

/// The rules whose ATLAS techniques resolve to no NIST AI RMF subcategory,
/// one id a line, as `scripts/frameworks-counts.py` writes them.
const PENDING_NIST: &str = include_str!("pending-nist.txt");

/// The table was written by the script in the tree: a script changed and
/// not run again (or a table edited by hand) fails here.
///
/// FAILS ON REVERT: edit the script without regenerating the table.
#[test]
fn the_table_is_what_the_generator_in_the_tree_writes() {
    let digest = Sha256::digest(GENERATOR);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        table().generator_sha256,
        hex,
        "run scripts/gen-frameworks.py again: the table was written by another version"
    );
}

/// Every ATLAS technique a rule names is in the table, where ATLAS has it
/// now (a technique it moved resolves to where it went).
#[test]
fn every_technique_a_rule_names_is_in_the_table() {
    let engine = RuleEngine::load_embedded();
    let mut missing = Vec::new();
    for (rule, refs) in engine.references() {
        for id in &refs.mitre_atlas {
            let resolved = Frameworks::of_atlas(std::slice::from_ref(id));
            if resolved.atlas.is_empty() {
                missing.push(format!("{rule}: {id}"));
            }
        }
    }
    assert!(missing.is_empty(), "not in ATLAS v2026.10: {missing:#?}");
}

/// Every rule that names an ATLAS technique resolves to a NIST AI RMF
/// subcategory, or is listed as pending: the sources say nothing for its
/// techniques, and nothing is guessed. The list is held to what the table
/// gives both ways: a rule that resolves is taken off, a new rule that does
/// not is added, each in the pull request that changes it.
#[test]
fn every_rule_with_a_technique_resolves_nist_or_is_listed_pending() {
    let engine = RuleEngine::load_embedded();
    let mut pending = BTreeSet::new();
    for (rule, refs) in engine.references() {
        if refs.mitre_atlas.is_empty() {
            continue;
        }
        if Frameworks::of_references(&refs).nist_ai_rmf.is_empty() {
            pending.insert(rule);
        }
    }
    let listed: BTreeSet<String> = PENDING_NIST
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    assert_eq!(
        pending, listed,
        "run scripts/frameworks-counts.py: pending-nist.txt is not what the table gives"
    );
}

/// The guard's own rules: each mapped one names techniques the table
/// holds, with a reason; none is both mapped and left unmapped.
#[test]
fn the_guard_rules_map_to_techniques_the_table_holds() {
    for (rule, ids, why) in BUILTIN {
        assert!(!why.trim().is_empty(), "{rule}: a reason");
        let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
        let block = Frameworks::of_atlas(&ids);
        assert_eq!(block.atlas.len(), ids.len(), "{rule}: {ids:?}");
        assert!(
            UNMAPPED_BUILTIN.iter().all(|(other, _)| other != rule),
            "{rule} is mapped and unmapped"
        );
    }
    for (rule, why) in UNMAPPED_BUILTIN {
        assert!(!why.trim().is_empty(), "{rule}: a reason");
        assert!(Frameworks::of_builtin(rule).is_none(), "{rule}");
    }
}

/// Five techniques read by hand in the pinned sources (ATLAS
/// `dist/v6/ATLAS-2026.10.yaml`, CoSAI `risk-map/yaml`): the names, the
/// tactics, and the NIST subcategories the CoSAI controls give.
#[test]
fn five_techniques_read_by_hand_in_the_sources() {
    let block = |id: &str| Frameworks::of_atlas(&[id.to_string()]);

    let pi = block("AML.T0051");
    assert_eq!(pi.atlas[0].name, "LLM Prompt Injection");
    assert_eq!(pi.atlas[0].tactics, vec!["Execution".to_string()]);
    assert_eq!(pi.nist_ai_rmf, vec!["MAP 3.4", "MEASURE 2.7"]);

    let indirect = block("AML.T0051.001");
    assert_eq!(indirect.atlas[0].name, "LLM Prompt Injection: Indirect");
    assert_eq!(
        indirect.nist_ai_rmf, pi.nist_ai_rmf,
        "a sub-technique takes its parent's risks"
    );

    let tool = block("AML.T0053");
    assert_eq!(tool.atlas[0].name, "AI Agent Tool Invocation");
    assert_eq!(
        tool.atlas[0].tactics,
        vec!["Execution", "Privilege Escalation", "Lateral Movement"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()
    );
    assert_eq!(tool.nist_ai_rmf, vec!["MEASURE 2.7"]);
    assert_eq!(tool.owasp_llm, vec!["LLM06:2025"]);

    let creds = block("AML.T0055");
    assert_eq!(creds.atlas[0].name, "Unsecured Credentials");
    assert_eq!(creds.nist_ai_rmf, vec!["MEASURE 2.10", "MEASURE 2.7"]);

    let moved = block("AML.T0057");
    assert_eq!(moved.atlas[0].id, "AML.T0085.002");
    assert_eq!(moved.atlas[0].moved_from.as_deref(), Some("AML.T0057"));
    assert_eq!(
        moved.atlas[0].name,
        "Data from AI Services: Conversation Context and Memory"
    );
    assert!(
        moved.nist_ai_rmf.is_empty(),
        "no CoSAI control gives it one"
    );
}

/// A control's owners are CoSAI's personas, by CoSAI's names.
#[test]
fn a_control_is_owned_by_cosai_personas() {
    let pi = Frameworks::of_atlas(&["AML.T0051".to_string()]);
    assert!(!pi.cosai_controls.is_empty());
    for control in &pi.cosai_controls {
        assert!(!control.owners.is_empty(), "{}", control.id);
        for owner in &control.owners {
            assert!(
                !owner.to_ascii_lowercase().contains("security team"),
                "{owner}"
            );
        }
    }
}

/// No references, no block: it serializes to nothing at all.
#[test]
fn no_references_is_an_empty_block() {
    let block = Frameworks::of_references(&AtrReferences::default());
    assert!(block.is_empty());
    assert_eq!(serde_json::to_value(&block).unwrap(), serde_json::json!({}));
    assert!(Frameworks::of_atlas(&["AML.T9999".to_string()]).is_empty());
}

/// The reverse map: an ATT&CK technique to the ATLAS techniques that hold
/// it, from each technique's ATT&CK reference.
#[test]
fn an_attack_technique_maps_back_to_atlas() {
    let found = atlas_for_attack("T1059");
    assert!(found.iter().any(|id| id == "AML.T0050"), "{found:?}");
    assert!(atlas_for_attack("T0000").is_empty());
}
