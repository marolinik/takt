//! Audit B probe (reviewer, not part of the proof): what `*` matched before the S02 fix.
use takt_graph::frozen::{is_frozen_path, simple_glob_match};

#[test]
fn a_star_without_a_slash_still_reaches_files_in_subdirectories() {
    assert!(simple_glob_match("*.snap", "tests/snapshots/a.snap"));
}

#[test]
fn a_star_after_a_directory_still_reaches_nested_files() {
    assert!(simple_glob_match("golden/*", "golden/sub/expected.txt"));
}

#[test]
fn a_user_glob_still_freezes_nested_files() {
    let globs = vec!["*.snap".to_string()];
    assert!(is_frozen_path("ui/snapshots/login.snap", false, &globs));
}
