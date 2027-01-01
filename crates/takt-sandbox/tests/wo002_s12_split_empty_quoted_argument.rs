//! WO-002 held-out case S12 (FROZEN - do not edit).
//! Target file: crates/takt-sandbox/src/lib.rs
//!
//! `""` and `''` on a command line are arguments - empty ones. Dropping them shifts every
//! argument after them (`-m "" file` turns into `-m file`).

use takt_sandbox::split_command_args;

#[test]
fn an_empty_quoted_argument_is_kept() {
    assert_eq!(
        split_command_args(r#"git commit --allow-empty-message -m """#),
        ["git", "commit", "--allow-empty-message", "-m", ""]
    );
    assert_eq!(split_command_args("printf '' done"), ["printf", "", "done"]);
    assert_eq!(
        split_command_args(r#"tool "" '' last"#),
        ["tool", "", "", "last"]
    );
}

#[test]
fn empty_quotes_glued_to_text_add_nothing_and_split_nothing() {
    assert_eq!(split_command_args(r#"echo a""b"#), ["echo", "ab"]);
    assert_eq!(split_command_args(r#"echo ""x"#), ["echo", "x"]);
    assert_eq!(split_command_args(r#"--name="" next"#), ["--name=", "next"]);
}

#[test]
fn quoted_text_with_blanks_stays_one_argument() {
    assert_eq!(
        split_command_args(r#"cargo test --features "a b" -- --exact 'my test'"#),
        [
            "cargo",
            "test",
            "--features",
            "a b",
            "--",
            "--exact",
            "my test"
        ]
    );
    assert_eq!(
        split_command_args(r#"say "it's" 'a "b"'"#),
        ["say", "it's", "a \"b\""]
    );
}

#[test]
fn blanks_between_arguments_produce_no_empty_arguments() {
    assert_eq!(
        split_command_args("  cargo   test\t--quiet  "),
        ["cargo", "test", "--quiet"]
    );
    assert!(split_command_args("").is_empty());
    assert!(split_command_args("   ").is_empty());
}
