//! Audit C probe (reviewer): a repair commit that touched two files leaves its lesson at both.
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
async fn a_repair_of_two_files_is_remembered_at_both() {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q", "-b", "main"]);
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(
        repo.path().join("src/calc.rs"),
        "pub fn div(a: i32, b: i32) -> i32 { a / b }\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("src/parse.rs"),
        "pub fn num(s: &str) -> i32 { s.parse().unwrap() }\n",
    )
    .unwrap();
    git(repo.path(), &["add", "src/calc.rs", "src/parse.rs"]);
    git(
        repo.path(),
        &["commit", "-q", "-m", "fix: reject zero and empty input"],
    );

    let store_dir = tempfile::tempdir().unwrap();
    let scars = ScarStore::open(store_dir.path()).unwrap();
    let count = GitConnector::mine_historical_scars(repo.path(), &scars, 50)
        .await
        .unwrap();
    assert_eq!(count, 2, "one lesson per repaired file");

    for file in ["src/calc.rs", "src/parse.rs"] {
        let found = scars.query_relevant(file, None, 5).unwrap();
        assert_eq!(
            found.len(),
            1,
            "editing {file} again must surface the lesson"
        );
    }
}
