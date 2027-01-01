//! WO-002 held-out case S02 (FROZEN - do not edit).
//! Target file: crates/takt-graph/src/frozen.rs
//!
//! In a `[contract] frozen` glob, a `**` path segment stands for ZERO or more directories.
//! `fixtures/**/*.json` therefore covers `fixtures/a.json` as well as `fixtures/x/y/a.json`.
//! A glob that silently misses the top-level files leaves part of the contract editable.

use takt_graph::frozen::{is_frozen_path, simple_glob_match};

#[test]
fn an_inner_double_star_matches_zero_directories() {
    assert!(simple_glob_match("fixtures/**/*.json", "fixtures/a.json"));
    assert!(simple_glob_match(
        "golden/**/expected.txt",
        "golden/expected.txt"
    ));
}

#[test]
fn an_inner_double_star_matches_one_or_more_directories() {
    assert!(simple_glob_match("fixtures/**/*.json", "fixtures/x/a.json"));
    assert!(simple_glob_match(
        "fixtures/**/*.json",
        "fixtures/x/y/a.json"
    ));
    assert!(simple_glob_match(
        "golden/**/expected.txt",
        "golden/v2/eu/expected.txt"
    ));
}

#[test]
fn every_double_star_in_a_pattern_may_be_empty_independently() {
    let pattern = "data/**/cases/**/input.txt";
    assert!(simple_glob_match(pattern, "data/cases/input.txt"));
    assert!(simple_glob_match(pattern, "data/eu/cases/input.txt"));
    assert!(simple_glob_match(pattern, "data/cases/2024/input.txt"));
    assert!(simple_glob_match(
        pattern,
        "data/eu/de/cases/2024/q1/input.txt"
    ));
}

#[test]
fn the_fixed_parts_of_the_pattern_still_have_to_match() {
    assert!(!simple_glob_match("fixtures/**/*.json", "other/a.json"));
    assert!(!simple_glob_match("fixtures/**/*.json", "fixtures/a.yaml"));
    assert!(!simple_glob_match(
        "fixtures/**/*.json",
        "fixtures-old/a.json"
    ));
    assert!(!simple_glob_match(
        "data/**/cases/**/input.txt",
        "data/eu/input.txt"
    ));
    assert!(!simple_glob_match(
        "data/**/cases/**/input.txt",
        "data/cases/output.txt"
    ));
}

#[test]
fn leading_and_trailing_double_stars_keep_working() {
    assert!(simple_glob_match("suites/**", "suites/cts.json"));
    assert!(simple_glob_match("suites/**", "suites/rfc/9535/cts.json"));
    assert!(simple_glob_match(
        "**/snapshots/*.snap",
        "snapshots/ui.snap"
    ));
    assert!(simple_glob_match(
        "**/snapshots/*.snap",
        "crates/app/snapshots/ui.snap"
    ));
    assert!(!simple_glob_match("suites/**", "suite/cts.json"));
}

#[test]
fn a_user_glob_with_an_inner_double_star_freezes_top_level_files_too() {
    let globs = vec!["golden/**/*.txt".to_string()];
    assert!(is_frozen_path("golden/expected.txt", false, &globs));
    assert!(is_frozen_path("golden/v2/expected.txt", false, &globs));
    assert!(!is_frozen_path("src/golden.rs", false, &globs));
}
