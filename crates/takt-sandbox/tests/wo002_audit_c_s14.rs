//! Audit C probe (reviewer): what a landed result leaves behind, and what a failed one puts back.
use std::collections::HashMap;
use takt_sandbox::shadow::atomic_apply_with_undo;

#[test]
fn a_landed_result_leaves_no_temporary_file() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    let target = tmp.path().join("src").join("a.rs");
    std::fs::write(&target, "pub fn a() -> i32 { 1 }\n").unwrap();

    let files = vec![(
        "src/a.rs".to_string(),
        "pub fn a() -> i32 { 2 }\n".to_string(),
    )];
    atomic_apply_with_undo(tmp.path(), "run-clean", &files, &HashMap::new()).unwrap();

    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "pub fn a() -> i32 { 2 }\n"
    );
    let left: Vec<String> = std::fs::read_dir(tmp.path().join("src"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "a.rs")
        .collect();
    assert!(left.is_empty(), "left beside the target: {:?}", left);
}

#[cfg(windows)]
#[test]
fn a_failed_second_file_puts_the_first_one_back() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    let first = tmp.path().join("src").join("a.rs");
    let second = tmp.path().join("src").join("b.rs");
    std::fs::write(&first, "pub fn a() -> i32 { 1 }\n").unwrap();
    std::fs::write(&second, "pub fn b() -> i32 { 1 }\n").unwrap();

    // Another program holds the second file: others may read it, nobody may write, delete or replace it.
    let _held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&second)
        .unwrap();

    let files = vec![
        (
            "src/a.rs".to_string(),
            "pub fn a() -> i32 { 2 }\n".to_string(),
        ),
        (
            "src/b.rs".to_string(),
            "pub fn b() -> i32 { 2 }\n".to_string(),
        ),
    ];
    let result = atomic_apply_with_undo(tmp.path(), "run-half", &files, &HashMap::new());
    assert!(
        result.is_err(),
        "the second file could not be written, yet the apply reported success"
    );
    assert_eq!(
        std::fs::read_to_string(&first).unwrap(),
        "pub fn a() -> i32 { 1 }\n",
        "the apply failed, but the first file was not put back"
    );
}
