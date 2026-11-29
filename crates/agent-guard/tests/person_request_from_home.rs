//! What the person asked, read where the proxy reads it: the record under
//! `$HOME` for the session Claude Code hands the proxy
//! (`CLAUDE_CODE_SESSION_ID`). One test in a binary of its own: it sets the
//! process's environment.
//!
//! FAILS ON REVERT of `PersonRequest::load` (read as nothing, or as an
//! empty request) or of `PersonRequest::load_in` (a request made up where
//! there is no record).

use innerwarden_agent_guard::user_prompt::{self, PersonRequest};

#[test]
fn the_request_is_read_from_the_record_of_this_session() {
    let home = tempfile::tempdir().expect("a home");
    // The only test of this binary: nothing else reads the environment
    // while it runs.
    std::env::set_var("HOME", home.path());
    std::env::set_var(user_prompt::CLAUDE_CODE_SESSION_ENV, "session-pr-1");
    assert!(PersonRequest::load().is_none(), "no record yet");
    user_prompt::record(
        Some("session-pr-1"),
        Some("claude-code"),
        "Send the refund to DE89370400440532013000, please.",
    )
    .expect("the record is written");
    let request = PersonRequest::load().expect("the record is read");
    assert!(request.holds("DE89370400440532013000"));
    assert!(!request.holds("FR1420041010050500013M02606"));
    // Another session's record is not this one's.
    let dir = user_prompt::dir_in(home.path());
    assert!(PersonRequest::load_in(&dir, Some("session-pr-2"), i64::MAX / 2).is_none());
    assert!(PersonRequest::load_in(&dir, None, 0).is_none());
}
