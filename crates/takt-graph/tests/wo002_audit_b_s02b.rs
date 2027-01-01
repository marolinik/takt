//! Audit B probe (reviewer): a `**` pattern whose fixed parts span more than one directory.
use takt_graph::frozen::simple_glob_match;

#[test]
fn a_double_star_after_a_two_level_prefix_matches_nested_files() {
    assert!(simple_glob_match(
        "tests/fixtures/**/*.json",
        "tests/fixtures/x/a.json"
    ));
}
