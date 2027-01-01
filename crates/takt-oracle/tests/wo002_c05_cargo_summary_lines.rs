//! WO-002 control case C05 (FROZEN - do not edit).
//! Target file: crates/takt-oracle/src/verdict.rs
//!
//! With `--no-fail-fast` cargo closes a red run with its own summary:
//! `error: 2 targets failed:` followed by the list of targets. That line reports failed TESTS.
//! It is not a compiler error, and a run that compiled cleanly has zero compile errors.

use takt_oracle::parse_oracle_output;

const TWO_TARGETS_FAILED: &str = "\
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.52s
     Running tests/goal.rs (target/debug/deps/goal-1a2b3c4d5e6f7a8b)

running 1 test
test price_adds_vat ... FAILED

failures:

---- price_adds_vat stdout ----
thread 'price_adds_vat' panicked at tests/goal.rs:3:5:
assertion `left == right` failed
  left: 100
 right: 120

failures:
    price_adds_vat

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: test failed, to rerun pass `--test goal`
     Running tests/keep.rs (target/debug/deps/keep-9f8e7d6c5b4a3f2e)

running 2 tests
test shipping_bands ... FAILED
test shipping_is_never_negative ... ok

failures:

---- shipping_bands stdout ----
thread 'shipping_bands' panicked at tests/keep.rs:4:5:
shipping for 11 kg was 8

failures:
    shipping_bands

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

error: test failed, to rerun pass `--test keep`
error: 2 targets failed:
    `--test goal`
    `--test keep`
";

#[test]
fn the_list_of_failed_targets_is_not_a_compiler_error() {
    let v = parse_oracle_output(TWO_TARGETS_FAILED, Some(101), 40, None);
    assert_eq!(v.compile_errors, 0, "the run compiled; only tests failed");
    assert!(v.built);
    assert_eq!(v.failed_count(), 2, "failed: {:?}", v.failed_tests);
    assert_eq!(v.passed_count(), 1, "passed: {:?}", v.passed_tests);
}

#[test]
fn the_single_target_form_is_not_a_compiler_error_either() {
    let one = TWO_TARGETS_FAILED.replace(
        "error: 2 targets failed:\n    `--test goal`\n    `--test keep`\n",
        "error: 1 target failed:\n    `--test goal`\n",
    );
    assert!(one.contains("error: 1 target failed:"));
    let v = parse_oracle_output(&one, Some(101), 40, None);
    assert_eq!(v.compile_errors, 0);
    assert!(v.built);
}

#[test]
fn compiler_errors_are_still_counted() {
    let broken = "\
   Compiling shop v0.1.0 (/work/shop)
error[E0308]: mismatched types
 --> src/lib.rs:2:5
  |
1 | pub fn price(net: i64) -> i64 {
  |                           --- expected `i64` because of return type
2 |     \"free\"
  |     ^^^^^^ expected `i64`, found `&str`

error[E0425]: cannot find value `total` in this scope
 --> src/lib.rs:6:5
  |
6 |     total
  |     ^^^^^ not found in this scope

error: could not compile `shop` (lib) due to 2 previous errors
";
    let v = parse_oracle_output(broken, Some(101), 300, None);
    assert_eq!(
        v.compile_errors, 2,
        "two compiler errors, the closing summary is not a third"
    );
    assert!(!v.built);
}

#[test]
fn a_green_run_has_no_compile_errors() {
    let green = "\
     Running tests/goal.rs (target/debug/deps/goal-1a2b3c4d5e6f7a8b)

running 1 test
test price_adds_vat ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
";
    let v = parse_oracle_output(green, Some(0), 20, None);
    assert_eq!(v.compile_errors, 0);
    assert!(v.is_green());
}
