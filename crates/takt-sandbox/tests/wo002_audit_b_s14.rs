//! Audit B probe (reviewer, not part of the proof; Windows only): landing a result while another
//! program holds the target open without allowing it to be deleted or replaced by rename.
#![cfg(windows)]
use std::collections::HashMap;
use std::os::windows::fs::OpenOptionsExt;
use takt_sandbox::shadow::atomic_apply_with_undo;

const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_WRITE: u32 = 0x2;

#[test]
fn a_result_lands_while_another_program_reads_the_target() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    let target = tmp.path().join("src").join("a.rs");
    std::fs::write(&target, "pub fn a() -> i32 { 1 }\n").unwrap();

    // An editor, indexer or scanner: read access, others may read and write, nobody may delete.
    let _held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&target)
        .unwrap();

    let files = vec![(
        "src/a.rs".to_string(),
        "pub fn a() -> i32 { 2 }\n".to_string(),
    )];
    let result = atomic_apply_with_undo(tmp.path(), "run-held", &files, &HashMap::new());
    assert!(result.is_ok(), "apply failed: {:?}", result.err());
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "pub fn a() -> i32 { 2 }\n"
    );
}
