//! WO-002 control case C01 (FROZEN - do not edit).
//! Target file: crates/takt-graph/src/frozen.rs
//!
//! An inline test stays part of the contract when a comment stands between its attribute and
//! the item, or between two of its attributes. Such a test is captured exactly like one without
//! the comment: a `#[test]` function as that function, a `#[cfg(test)]` module as the whole
//! module - including the helpers inside it.

use takt_graph::frozen::{FrozenSet, extract_rust_inline_tests};

const PROD: &str = "pub fn double(x: i32) -> i32 {\n    x * 2\n}\n\n";
const TEST_FN: &str = "fn doubles() {\n    assert_eq!(double(21), 42);\n}\n";
const TEST_MOD: &str = "mod tests {\n    use super::*;\n\n    fn expected() -> i32 {\n        42\n    }\n\n    #[test]\n    fn doubles() {\n        assert_eq!(double(21), expected());\n    }\n}\n";

fn capture(source: &str) -> (tempfile::TempDir, FrozenSet) {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::write(tmp.path().join("src/lib.rs"), source).unwrap();
    let frozen = FrozenSet::capture(tmp.path(), false, &[]).unwrap();
    (tmp, frozen)
}

/// True when the candidate is refused as a rewrite of an inline test.
fn refused(source: &str, candidate: &str) -> bool {
    assert_ne!(
        source, candidate,
        "the candidate must differ from the source"
    );
    let (_tmp, frozen) = capture(source);
    frozen
        .verify_inline_tests_intact("src/lib.rs", candidate)
        .is_err()
}

fn fn_with(between: &str) -> String {
    format!("{PROD}#[test]\n{between}{TEST_FN}")
}

fn mod_with(attributes: &str) -> String {
    format!("{PROD}{attributes}{TEST_MOD}")
}

#[test]
fn a_line_comment_after_the_test_attribute_keeps_the_test_frozen() {
    let source = fn_with("// regression: doubling used to overflow\n");
    assert!(refused(&source, &source.replace("42", "0")));
}

#[test]
fn a_block_comment_after_the_test_attribute_keeps_the_test_frozen() {
    let source = fn_with("/* see issue 12 */\n");
    assert!(refused(&source, &source.replace("42", "0")));
}

#[test]
fn a_trailing_comment_on_an_attribute_keeps_the_whole_module_frozen() {
    let source = mod_with("#[cfg(test)]\n#[allow(clippy::unwrap_used)] // tests may unwrap\n");
    // Only the helper inside the test module changes.
    assert!(refused(
        &source,
        &source.replace("        42\n", "        0\n")
    ));
}

#[test]
fn a_comment_line_between_two_attributes_keeps_the_whole_module_frozen() {
    let source = mod_with("#[cfg(test)]\n// unit tests live here\n#[allow(dead_code)]\n");
    assert!(refused(
        &source,
        &source.replace("        42\n", "        0\n")
    ));
}

#[test]
fn such_tests_are_captured_as_one_item_starting_at_the_first_attribute() {
    let source = fn_with("// regression: doubling used to overflow\n");
    let slices = extract_rust_inline_tests(&source);
    assert_eq!(
        slices.len(),
        1,
        "{:?}",
        slices.iter().map(|s| &s.text).collect::<Vec<_>>()
    );
    assert!(slices[0].text.starts_with("#[test]") && slices[0].text.trim_end().ends_with('}'));
    assert!(slices[0].text.contains("fn doubles()"));

    let source = mod_with("#[cfg(test)]\n#[allow(clippy::unwrap_used)] // tests may unwrap\n");
    let slices = extract_rust_inline_tests(&source);
    assert_eq!(
        slices.len(),
        1,
        "{:?}",
        slices.iter().map(|s| &s.text).collect::<Vec<_>>()
    );
    assert!(slices[0].text.starts_with("#[cfg(test)]"));
    assert!(slices[0].text.contains("fn expected()") && slices[0].text.contains("fn doubles()"));
}

#[test]
fn production_code_next_to_such_tests_can_still_be_edited() {
    for source in [
        fn_with("// regression: doubling used to overflow\n"),
        fn_with("/* see issue 12 */\n"),
        mod_with("#[cfg(test)]\n#[allow(clippy::unwrap_used)] // tests may unwrap\n"),
        mod_with("#[cfg(test)]\n// unit tests live here\n#[allow(dead_code)]\n"),
    ] {
        let (_tmp, frozen) = capture(&source);
        let candidate = source.replace("x * 2", "x + x");
        assert!(
            frozen
                .verify_inline_tests_intact("src/lib.rs", &candidate)
                .is_ok(),
            "{source}"
        );
    }
}

#[test]
fn tests_without_such_comments_stay_frozen_as_before() {
    let source = fn_with("");
    assert!(refused(&source, &source.replace("42", "0")));
    let source = mod_with("#[cfg(test)]\n");
    assert!(refused(
        &source,
        &source.replace("        42\n", "        0\n")
    ));
}
