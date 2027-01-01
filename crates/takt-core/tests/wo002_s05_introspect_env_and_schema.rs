//! WO-002 held-out case S05 (FROZEN - do not edit).
//! Target file: crates/takt-core/src/introspect.rs
//!
//! Two facts the environment scan must get right:
//! 1. `.env.example` files often use the shell form `export KEY=value`; the key is `KEY`.
//! 2. Only the directories `.git`, `target` and `node_modules` themselves are skipped while
//!    looking for schema files - not every path whose name merely starts with those letters.

use takt_core::EnvIntrospection;

fn write(root: &std::path::Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[test]
fn exported_keys_are_reported_without_the_export_keyword() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        ".env.example",
        "# payments\nexport STRIPE_KEY=sk_test_placeholder\nexport   DATABASE_URL=postgres://localhost/app\nPLAIN_FLAG=1\n",
    );
    let info = EnvIntrospection::scan(tmp.path());
    assert_eq!(
        info.env_example_keys,
        ["STRIPE_KEY", "DATABASE_URL", "PLAIN_FLAG"]
    );
}

#[test]
fn a_key_that_only_starts_with_the_word_export_is_kept_whole() {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        ".env.example",
        "EXPORT_BUCKET=reports\nexporter_port=9100\n",
    );
    let info = EnvIntrospection::scan(tmp.path());
    assert_eq!(info.env_example_keys, ["EXPORT_BUCKET", "exporter_port"]);
}

#[test]
fn schema_files_next_to_look_alike_names_are_found() {
    let tmp = tempfile::tempdir().unwrap();
    for rel in [
        "targets/staging/init.sql",
        "target_state.sql",
        ".github/api.graphql",
        ".gitlab/schema.proto",
        "node_modules_patches/fix.sql",
        "db/schema.sql",
    ] {
        write(tmp.path(), rel, "-- schema\n");
    }
    let mut found = EnvIntrospection::scan(tmp.path()).schema_files;
    found.sort();
    assert_eq!(
        found,
        [
            ".github/api.graphql",
            ".gitlab/schema.proto",
            "db/schema.sql",
            "node_modules_patches/fix.sql",
            "target_state.sql",
            "targets/staging/init.sql",
        ]
    );
}

#[test]
fn the_real_build_and_vcs_directories_are_still_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    for rel in [
        "target/debug/dump.sql",
        "node_modules/pkg/schema.graphql",
        ".git/hooks/x.sql",
        "api/v1.proto",
    ] {
        write(tmp.path(), rel, "-- schema\n");
    }
    let found = EnvIntrospection::scan(tmp.path()).schema_files;
    assert_eq!(found, ["api/v1.proto"]);
}
