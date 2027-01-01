//! WO-002 bootstrap acceptance B03 (FROZEN - do not edit).
//! Install as `crates/takt-sandbox/tests/wo002_b03_shadow_sync_is_incremental.rs`.
//!
//! The shadow workspace is only warm if an unchanged file is left alone: copying it again gives
//! it a new modification time, and cargo then rebuilds everything that depends on it. This must
//! hold on every platform (file copies keep the modification time on Windows, not on Linux/macOS).

use std::path::Path;
use takt_core::PolicyConfig;
use takt_sandbox::shadow::ShadowWorkspace;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn sync(repo: &Path) -> (usize, usize, std::path::PathBuf) {
    let shadow = ShadowWorkspace::open_and_sync(repo, &PolicyConfig::default()).unwrap();
    (
        shadow.files_copied,
        shadow.files_removed,
        shadow.workdir.clone(),
    )
}

// One test per binary: it sets a process-wide environment variable.
#[test]
fn only_changed_files_are_copied_again() {
    let tmp = tempfile::tempdir().unwrap();
    // SAFETY: this test binary has a single test, so no other thread reads the environment.
    unsafe { std::env::set_var("TAKT_HOME", tmp.path().join("takt-home")) };
    let repo = tmp.path().join("repo");
    write(
        &repo,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&repo, "src/lib.rs", "pub fn a() -> i32 { 1 }\n");
    write(&repo, "src/util.rs", "pub fn b() -> i32 { 1 }\n");

    let (copied, removed, workdir) = sync(&repo);
    assert_eq!((copied, removed), (3, 0), "first sync copies everything");

    let (copied, removed, _) = sync(&repo);
    assert_eq!(
        (copied, removed),
        (0, 0),
        "nothing changed, nothing may be copied"
    );

    let mtime_before = std::fs::metadata(workdir.join("src/util.rs"))
        .unwrap()
        .modified()
        .unwrap();

    // Same length, different content: only the modification time and the bytes tell.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    write(&repo, "src/lib.rs", "pub fn a() -> i32 { 2 }\n");
    let (copied, removed, _) = sync(&repo);
    assert_eq!(
        (copied, removed),
        (1, 0),
        "exactly the edited file is copied"
    );
    assert_eq!(
        std::fs::read_to_string(workdir.join("src/lib.rs")).unwrap(),
        "pub fn a() -> i32 { 2 }\n"
    );
    let mtime_after = std::fs::metadata(workdir.join("src/util.rs"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        mtime_before, mtime_after,
        "an untouched file keeps its modification time in the shadow"
    );

    std::fs::remove_file(repo.join("src/util.rs")).unwrap();
    let (copied, removed, _) = sync(&repo);
    assert_eq!(
        (copied, removed),
        (0, 1),
        "a file deleted in the repository leaves the shadow"
    );
}
