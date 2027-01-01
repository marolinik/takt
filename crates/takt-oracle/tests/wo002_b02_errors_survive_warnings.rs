//! WO-002 bootstrap acceptance B02 (FROZEN - do not edit).
//! Install as `crates/takt-oracle/tests/wo002_b02_errors_survive_warnings.rs`.
//!
//! When a build fails, the compiler errors are what the model has to see. Warnings - also the
//! `-->` and `|` lines that belong to them - must never push an error out of the compressed text.

use takt_oracle::compress_oracle_output;

fn noisy_build() -> String {
    let mut out = String::from("   Compiling noisy v0.1.0 (/work/noisy)\n");
    for i in 1..=15 {
        out.push_str(&format!(
            "warning: unused variable: `v{i}`\n --> src/util.rs:{line}:9\n  |\n{line} |     let v{i} = {i};\n  |         ^^ help: if this is intentional, prefix it with an underscore: `_v{i}`\n  |\n  = note: `#[warn(unused_variables)]` on by default\n\n",
            line = 10 + i
        ));
    }
    out.push_str(
        "warning: `noisy` (lib) generated 15 warnings\n   Compiling app v0.1.0 (/work/app)\n",
    );
    out.push_str(
        "error[E0308]: mismatched types\n --> src/lib.rs:4:5\n  |\n3 | pub fn answer() -> i32 {\n  |                    --- expected `i32` because of return type\n4 |     \"forty-two\"\n  |     ^^^^^^^^^^^ expected `i32`, found `&str`\n\n",
    );
    out.push_str("error[E0425]: cannot find value `total` in this scope\n --> src/lib.rs:9:5\n  |\n9 |     total\n  |     ^^^^^ not found in this scope\n\n");
    out.push_str("error: could not compile `app` (lib) due to 2 previous errors\n");
    out
}

#[test]
fn both_errors_and_their_locations_survive_fifteen_warnings() {
    let text = compress_oracle_output(&noisy_build());
    for needle in [
        "E0308",
        "src/lib.rs:4:5",
        "expected `i32`, found `&str`",
        "E0425",
        "src/lib.rs:9:5",
    ] {
        assert!(text.contains(needle), "`{needle}` is missing from:\n{text}");
    }
}

#[test]
fn the_errors_come_before_any_warning() {
    let text = compress_oracle_output(&noisy_build());
    let first_error = text
        .find("error[E0308]")
        .expect("the first error is present");
    if let Some(first_warning) = text.find("warning:") {
        assert!(
            first_error < first_warning,
            "a warning is listed before the first error:\n{text}"
        );
    }
}

#[test]
fn the_text_stays_small() {
    let text = compress_oracle_output(&noisy_build());
    assert!(
        text.lines().count() <= 40,
        "{} lines:\n{text}",
        text.lines().count()
    );
}

#[test]
fn a_build_with_warnings_only_still_reports_them() {
    let mut raw = String::from("   Compiling noisy v0.1.0 (/work/noisy)\n");
    raw.push_str("warning: unused variable: `v1`\n --> src/util.rs:11:9\n  |\n11 |     let v1 = 1;\n  |         ^^\n\n");
    raw.push_str("test tests::adds ... FAILED\n\nfailures:\n\n---- tests::adds stdout ----\nassertion `left == right` failed\n  left: 3\n right: 4\n");
    let text = compress_oracle_output(&raw);
    assert!(
        text.contains("left: 3") && text.contains("right: 4"),
        "{text}"
    );
}
