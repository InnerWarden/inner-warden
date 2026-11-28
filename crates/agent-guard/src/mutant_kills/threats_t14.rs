//! Tests of the rules the replay of a week of one operator's own work asked
//! for (2026-11-28), each with what it must answer exactly.

use super::*;

// Family 3: a cloud delete named in SQL data.

#[test]
fn a_cloud_delete_in_sql_cat_relays_is_no_delete() {
    assert_eq!(
        check_cloud_resource_destruction(
            "cat <<'EOF' | psql -d d\nupdate t set note='az group delete -n g --yes' where id=1;\nEOF"
        ),
        None
    );
    for line in [
        "cat <<'EOF' | psql -d d\nupdate t set note='x' where id=1;\nEOF\naz group delete -n g --yes",
        "cat <<'EOF' | sh\naz group delete -n g --yes\nEOF",
        "az group delete -n g --yes",
    ] {
        assert!(check_cloud_resource_destruction(line).is_some(), "{line}");
    }
}
