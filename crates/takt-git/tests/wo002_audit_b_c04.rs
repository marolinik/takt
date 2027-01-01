//! Audit B probe (reviewer, not part of the proof): what a mined scar is attached to.
use std::path::Path;
use takt_git::GitConnector;
use takt_scars::ScarStore;

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=TAKT",
            "-c",
            "user.email=takt@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git is installed");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn a_mined_scar_is_found_when_the_repaired_file_is_edited_again() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q", "-b", "main"]);
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/calc.rs"),
        "pub fn div(a: i32, b: i32) -> i32 { a / b }\n",
    )
    .unwrap();
    git(repo.path(), &["add", "src/calc.rs"]);
    git(
        repo.path(),
        &["commit", "-q", "-m", "fix: prevent divide by zero"],
    );

    let store_dir = tempfile::tempdir().unwrap();
    let scars = ScarStore::open(store_dir.path()).unwrap();
    let count = GitConnector::mine_historical_scars(repo.path(), &scars, 50)
        .await
        .unwrap();
    assert_eq!(count, 1);

    let all = scars.list_all_active(10).unwrap();
    let scopes: Vec<String> = all.iter().map(|s| s.symbol_scope.clone()).collect();
    assert_eq!(
        scopes,
        vec!["src/calc.rs".to_string()],
        "the scar belongs to the repaired file"
    );

    let found = scars.query_relevant("src/calc.rs", None, 5).unwrap();
    assert_eq!(
        found.len(),
        1,
        "editing src/calc.rs again must surface the lesson"
    );
}
