//! WO-002 held-out case S01 (FROZEN - do not edit).
//! Target file: crates/takt-oracle/src/verdict.rs
//!
//! libtest prints a `#[should_panic]` test as `test <name> - should panic ... <status>`.
//! Such a test must be recorded under its plain name - the name libtest itself uses in the
//! `---- <name> stdout ----` section and in the `failures:` list - exactly like any other test.
//! Without that, a failing `should_panic` test is invisible to the per-test accounting.

use std::collections::BTreeSet;
use takt_oracle::parse_oracle_output;

const OUTPUT: &str = "\
   Compiling demo v0.1.0 (/work/demo)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.41s
     Running unittests src/lib.rs (target/debug/deps/demo-0f3a9c1d2b4e5f60)

running 4 tests
test tests::adds ... ok
test tests::overflow_panics - should panic ... ok
test tests::rejects_zero - should panic ... FAILED
test tests::slow_path - should panic ... ignored

failures:

---- tests::rejects_zero stdout ----
note: test did not panic as expected at src/lib.rs:31:8

failures:
    tests::rejects_zero

test result: FAILED. 2 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: test failed, to rerun pass `--lib`
";

/// True when the set holds the test, with or without a `<binary>::` prefix.
fn has(set: &BTreeSet<String>, name: &str) -> bool {
    set.iter()
        .any(|id| id == name || id.ends_with(&format!("::{name}")))
}

#[test]
fn a_failing_should_panic_test_is_recorded_as_failed() {
    let v = parse_oracle_output(OUTPUT, Some(101), 12, None);
    assert!(
        has(&v.failed_tests, "tests::rejects_zero"),
        "failed: {:?}",
        v.failed_tests
    );
    assert_eq!(v.failed_tests.len(), 1, "failed: {:?}", v.failed_tests);
    assert_eq!(v.failed_count(), 1);
    assert!(!v.is_green());
}

#[test]
fn passing_should_panic_tests_are_recorded_as_passed() {
    let v = parse_oracle_output(OUTPUT, Some(101), 12, None);
    assert!(
        has(&v.passed_tests, "tests::adds"),
        "passed: {:?}",
        v.passed_tests
    );
    assert!(
        has(&v.passed_tests, "tests::overflow_panics"),
        "passed: {:?}",
        v.passed_tests
    );
    assert_eq!(v.passed_count(), 2, "passed: {:?}", v.passed_tests);
}

#[test]
fn an_ignored_should_panic_test_is_recorded_as_ignored() {
    let v = parse_oracle_output(OUTPUT, Some(101), 12, None);
    assert!(
        has(&v.ignored_tests, "tests::slow_path"),
        "ignored: {:?}",
        v.ignored_tests
    );
}

#[test]
fn the_marker_is_not_part_of_any_test_id() {
    let v = parse_oracle_output(OUTPUT, Some(101), 12, None);
    for id in v
        .passed_tests
        .iter()
        .chain(&v.failed_tests)
        .chain(&v.ignored_tests)
    {
        assert!(
            !id.contains("should panic") && !id.contains(' '),
            "unexpected test id {id:?}"
        );
    }
}

#[test]
fn the_failure_detail_is_filed_under_the_same_id_as_the_failed_test() {
    let v = parse_oracle_output(OUTPUT, Some(101), 12, None);
    let id = v
        .failed_tests
        .iter()
        .next()
        .expect("one failed test")
        .clone();
    let detail = v
        .failure_sections
        .get(&id)
        .unwrap_or_else(|| panic!("no detail for {id}: {:?}", v.failure_sections));
    assert!(detail.contains("did not panic as expected"), "{detail}");
}

#[test]
fn a_green_run_with_should_panic_tests_is_green() {
    let green = "\
     Running unittests src/lib.rs (target/debug/deps/demo-0f3a9c1d2b4e5f60)

running 2 tests
test tests::adds ... ok
test tests::overflow_panics - should panic ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let v = parse_oracle_output(green, Some(0), 9, None);
    assert!(v.is_green());
    assert_eq!(v.passed_count(), 2, "passed: {:?}", v.passed_tests);
    assert_eq!(v.failed_count(), 0);
}
