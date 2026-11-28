//! Tests of the readings the replay of a week of one operator's own work
//! asked for (2026-11-28): each written with what it must give exactly, so
//! a reading that drifts fails here before a verdict hides it.

use super::*;

// Family 3: SQL a `cat` relays to a SQL client.

/// The text of each range [`sql_data_bodies_relayed`] gives for `line`.
fn relayed(line: &str) -> Vec<&str> {
    sql_data_bodies_relayed(line)
        .into_iter()
        .map(|range| &line[range])
        .collect()
}

#[test]
fn a_body_cat_relays_to_a_sql_client_as_data_is_found() {
    let body = "update t set a='az group delete -n g --yes' where id=1;\n";
    for line in [
        format!("cat <<'EOF' | psql -d d\n{body}EOF"),
        format!("cat - <<'EOF' | psql -d d\n{body}EOF"),
        format!("cat <<'EOF' | ssh h1 \"psql -d d\"\n{body}EOF"),
        format!("cat <<'EOF' | psql -d d | grep -v x\n{body}EOF"),
    ] {
        assert_eq!(relayed(&line), vec![body], "{line}");
    }
}

#[test]
fn a_body_not_only_relayed_as_data_is_not_found() {
    let body = "update t set a='x' where id=1;\n";
    for line in [
        format!("cat <<'EOF' | psql -d d | sh\n{body}EOF"),
        format!("cat <<'EOF' | sh\n{body}EOF"),
        format!("cat x <<'EOF' | psql -d d\n{body}EOF"),
        format!("cat() {{ sh; }}; cat <<'EOF' | psql -d d\n{body}EOF"),
        format!("x=$(cat <<'EOF' | psql -d d\n{body}EOF\n)"),
        "cat <<'EOF' | psql -d d\n\\! rm -rf /tmp/x\nEOF".to_owned(),
        format!("cat <<'EOF' > f.sql\n{body}EOF"),
        format!("psql -d d <<'EOF'\n{body}EOF"),
        "echo hi".to_owned(),
        "cat <<'EOF' | psql (\nEOF".to_owned(),
    ] {
        assert!(relayed(&line).is_empty(), "{line}");
    }
}
