//! WO-002 held-out case S10 (FROZEN - do not edit).
//! Target file: crates/takt-graph/src/ego_graph.rs
//!
//! A Rust module that lives in `engine/mod.rs` is called `engine`, not `mod`. When neighbours of
//! such a file are ranked, "this file imports the target" has to be decided by the module name:
//! a file that says `use crate::engine::...` is close, a file that merely contains the word `mod`
//! (every `mod x;` line does) is not.

use takt_core::PolicyConfig;
use takt_graph::RepoGraph;

fn write(root: &std::path::Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn score_of(neighbors: &[(&takt_graph::FileNode, usize)], rel: &str) -> usize {
    neighbors
        .iter()
        .find(|(node, _)| node.rel_path == rel)
        .map(|(_, score)| *score)
        .unwrap_or_else(|| panic!("{rel} is missing from the neighbours"))
}

const ENGINE: &str = "pub fn tick() -> u32 {\n    1\n}\n";

#[test]
fn a_file_that_imports_the_module_outranks_one_that_only_declares_other_modules() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "src/engine/mod.rs", ENGINE);
    write(
        tmp.path(),
        "src/cli.rs",
        "use crate::engine::tick;\n\npub fn run_cli() -> u32 {\n    tick()\n}\n",
    );
    write(
        tmp.path(),
        "src/report.rs",
        "mod layout;\nmod colors;\n\npub fn render() -> String {\n    String::new()\n}\n",
    );

    let graph = RepoGraph::build(tmp.path(), &PolicyConfig::default()).unwrap();
    let neighbors = graph.ego_neighbors("src/engine/mod.rs", ENGINE);

    let cli = score_of(&neighbors, "src/cli.rs");
    let report = score_of(&neighbors, "src/report.rs");
    assert!(
        cli > report,
        "cli.rs imports the engine module ({cli}) but report.rs ranks at {report}"
    );
    assert_eq!(neighbors[0].0.rel_path, "src/cli.rs");
}

#[test]
fn declaring_the_module_counts_as_a_reference_to_it() {
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), "src/engine/mod.rs", ENGINE);
    write(
        tmp.path(),
        "src/lib.rs",
        "mod engine;\n\npub fn version() -> u32 {\n    7\n}\n",
    );
    write(
        tmp.path(),
        "src/report.rs",
        "mod layout;\n\npub fn render() -> String {\n    String::new()\n}\n",
    );

    let graph = RepoGraph::build(tmp.path(), &PolicyConfig::default()).unwrap();
    let neighbors = graph.ego_neighbors("src/engine/mod.rs", ENGINE);
    assert!(score_of(&neighbors, "src/lib.rs") > score_of(&neighbors, "src/report.rs"));
}

#[test]
fn an_ordinary_file_is_still_known_by_its_own_name() {
    let tmp = tempfile::tempdir().unwrap();
    let math = "pub fn determinant(n: i64) -> i64 {\n    n\n}\n";
    write(tmp.path(), "src/math.rs", math);
    write(
        tmp.path(),
        "src/solver.rs",
        "use crate::math::determinant;\n\npub fn solve() -> i64 {\n    determinant(2)\n}\n",
    );
    write(
        tmp.path(),
        "src/report.rs",
        "mod layout;\n\npub fn render() -> String {\n    String::new()\n}\n",
    );

    let graph = RepoGraph::build(tmp.path(), &PolicyConfig::default()).unwrap();
    let neighbors = graph.ego_neighbors("src/math.rs", math);
    assert!(score_of(&neighbors, "src/solver.rs") > score_of(&neighbors, "src/report.rs"));
}
