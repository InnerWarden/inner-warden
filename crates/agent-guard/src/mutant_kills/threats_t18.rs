//! A home the caller knows is read as every other path is: a home under
//! macOS's `/private` (a temporary home under `/private/var/folders`) is the
//! same home whether a line writes it with `/private` or without.

use super::*;

const HOME: &str = "/private/var/folders/t/home";

#[test]
fn a_home_under_private_is_the_home_however_it_is_written() {
    for line in [
        "rm -rf /private/var/folders/t/home",
        "rm -rf /var/folders/t/home",
        "rm -rf /System/Volumes/Data/private/var/folders/t/home",
        "mv /var/folders/t/home/.config /tmp/c",
    ] {
        assert_eq!(
            guard_config_ancestor_in_place(line, "/", Some(HOME)),
            Some((GUARD_CONFIG_ANCESTOR_TAKEN, 60)),
            "{line}"
        );
    }
    // A folder beside the home, or inside it below `.config`, is not.
    for line in [
        "rm -rf /private/var/folders/t/other",
        "rm -rf /var/folders/t/home/proj",
    ] {
        assert_eq!(
            guard_config_ancestor_in_place(line, "/", Some(HOME)),
            None,
            "{line}"
        );
    }
}
