//! WO-002 held-out case S09 (FROZEN - do not edit).
//! Target file: crates/takt-graph/src/ego_graph.rs
//!
//! `target`, `build`, `dist`, `venv`, ... are skipped INSIDE a repository. The repository's own
//! folder may carry any name: a project checked out into a folder called `build` is still a
//! project, and both the graph and the trigger scan have to see its files.

use takt_core::PolicyConfig;
use takt_graph::{RepoGraph, TriggerKind};

fn write(root: &std::path::Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn project(root: &std::path::Path) {
    write(
        root,
        "src/math.rs",
        "pub struct Matrix { pub n: usize }\npub fn determinant(m: &Matrix) -> i64 { m.n as i64 }\n",
    );
    write(
        root,
        "src/solver.rs",
        "// @loop: p99 under 2ms\npub fn solve(m: &Matrix) -> i64 {\n    let _ = determinant(m);\n    todo!()\n}\n",
    );
}

#[test]
fn a_repository_whose_folder_is_named_like_an_ignored_directory_is_indexed() {
    for name in ["build", "dist", "target", "venv", "node_modules"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(name);
        project(&root);
        let graph = RepoGraph::build(&root, &PolicyConfig::default()).unwrap();
        let mut files: Vec<&str> = graph.files.keys().map(String::as_str).collect();
        files.sort();
        assert_eq!(
            files,
            ["src/math.rs", "src/solver.rs"],
            "repository folder `{name}`"
        );
    }
}

#[test]
fn triggers_are_found_in_such_a_repository() {
    for name in ["build", "target", ".venv"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(name);
        project(&root);
        let triggers = RepoGraph::scan_triggers(&root, &PolicyConfig::default()).unwrap();
        assert_eq!(
            triggers.len(),
            2,
            "repository folder `{name}`: {triggers:?}"
        );
        assert!(
            triggers
                .iter()
                .any(|t| t.kind == TriggerKind::LoopAnnotation && t.rel_path == "src/solver.rs")
        );
        assert!(triggers.iter().any(
            |t| t.kind == TriggerKind::TodoPlaceholder && t.symbol.as_deref() == Some("solve")
        ));
    }
}

#[test]
fn ignored_directories_inside_the_repository_are_still_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("build");
    project(&root);
    write(
        &root,
        "target/debug/gen.rs",
        "pub fn generated() -> i32 { todo!() }\n",
    );
    write(&root, "build/out.rs", "pub fn out() -> i32 { todo!() }\n");
    write(
        &root,
        "node_modules/pkg/index.js",
        "function f() { throw new Error(\"TODO\"); }\n",
    );
    write(
        &root,
        "src/dist/bundle.rs",
        "pub fn bundled() -> i32 { todo!() }\n",
    );

    let graph = RepoGraph::build(&root, &PolicyConfig::default()).unwrap();
    let mut files: Vec<&str> = graph.files.keys().map(String::as_str).collect();
    files.sort();
    assert_eq!(files, ["src/math.rs", "src/solver.rs"]);

    let triggers = RepoGraph::scan_triggers(&root, &PolicyConfig::default()).unwrap();
    assert!(
        triggers
            .iter()
            .all(|t| t.rel_path.starts_with("src/") && !t.rel_path.contains("dist")),
        "{triggers:?}"
    );
}
