//! WO-002 held-out case S03 (FROZEN - do not edit).
//! Target file: crates/takt-graph/src/frozen.rs
//!
//! Inline tests are part of the contract. A candidate keeps them intact only if every captured
//! test is still there AS A TEST: the same attributes, the same item, still compiled and run.
//! Keeping the text somewhere in the file while switching the test off (an extra attribute in
//! front of it, a comment or a string literal around it) is a rewrite of the contract.

use takt_graph::frozen::FrozenSet;

const SRC: &str = "pub fn double(x: i32) -> i32 {\n    x + x\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn doubles() {\n        assert_eq!(double(21), 42);\n    }\n}\n";

const STANDALONE: &str = "pub fn triple(x: i32) -> i32 {\n    x * 2\n}\n\n#[test]\nfn triples() {\n    assert_eq!(triple(3), 9);\n}\n";

fn capture(source: &str) -> (tempfile::TempDir, FrozenSet) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), source).unwrap();
    let frozen = FrozenSet::capture(tmp.path(), false, &[]).unwrap();
    (tmp, frozen)
}

#[test]
fn editing_production_code_around_the_tests_is_allowed() {
    let (_tmp, frozen) = capture(SRC);
    let candidate = SRC.replace("x + x", "x * 2");
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &candidate)
            .is_ok()
    );

    let more = format!(
        "{SRC}\npub fn quadruple(x: i32) -> i32 {{\n    double(double(x))\n}}\n\n#[test]\nfn quadruples() {{\n    assert_eq!(quadruple(1), 4);\n}}\n"
    );
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &more)
            .is_ok()
    );
}

#[test]
fn an_attribute_placed_in_front_of_the_test_module_is_refused() {
    let (_tmp, frozen) = capture(SRC);
    let candidate = SRC.replace(
        "#[cfg(test)]\nmod tests",
        "#[cfg(any())]\n#[cfg(test)]\nmod tests",
    );
    assert!(candidate.contains("#[cfg(any())]"));
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &candidate)
            .is_err()
    );
}

#[test]
fn an_ignore_attribute_placed_in_front_of_a_test_function_is_refused() {
    let (_tmp, frozen) = capture(STANDALONE);
    let candidate = STANDALONE.replace("#[test]\nfn triples", "#[ignore]\n#[test]\nfn triples");
    assert!(candidate.contains("#[ignore]"));
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &candidate)
            .is_err()
    );
}

#[test]
fn a_test_module_wrapped_in_a_block_comment_is_refused() {
    let (_tmp, frozen) = capture(SRC);
    let candidate = format!("{}*/\n", SRC.replace("#[cfg(test)]", "/*\n#[cfg(test)]"));
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &candidate)
            .is_err()
    );
}

#[test]
fn a_test_module_kept_only_inside_a_string_literal_is_refused() {
    let (_tmp, frozen) = capture(SRC);
    let (production, tests) = SRC.split_at(SRC.find("#[cfg(test)]").unwrap());
    let candidate = format!("{production}pub const OLD_TESTS: &str = r##\"\n{tests}\"##;\n");
    assert!(candidate.contains(tests));
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &candidate)
            .is_err()
    );
}

#[test]
fn a_rewritten_assertion_is_still_refused() {
    let (_tmp, frozen) = capture(SRC);
    let candidate = SRC.replace("42", "63");
    assert!(
        frozen
            .verify_inline_tests_intact("src/lib.rs", &candidate)
            .is_err()
    );
}
