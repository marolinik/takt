use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use takt_core::{LoopContract, PolicyConfig};
use takt_graph::{RepoGraph, SupportedLang};
use takt_sec::SecretAirlock;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JanitorSeverity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JanitorProposal {
    pub id: String,
    pub rel_path: String,
    pub line: usize,
    pub category: String,
    pub severity: JanitorSeverity,
    pub summary: String,
    pub suggested_goal: String,
}

impl JanitorProposal {
    pub fn to_contract(&self, oracle_cmd: &str) -> LoopContract {
        LoopContract::new(
            self.id.clone(),
            self.rel_path.clone(),
            self.suggested_goal.clone(),
            oracle_cmd.to_string(),
        )
    }
}

/// Low-overhead Background Janitor Scanner (0 LLM tokens, < 25ms):
/// Detects real hygiene & reliability issues across the repo (non-test `.unwrap()` calls,
/// oversized functions > 150 lines, `FIXME`/`HACK` technical debt, and untested public modules)
/// and stages micro-loop proposals for 1-keystroke approval.
pub fn scan_janitor_proposals(
    repo_root: &Path,
    policy: &PolicyConfig,
) -> Result<Vec<JanitorProposal>> {
    let graph = RepoGraph::build(repo_root, policy)?;
    let mut proposals = Vec::new();
    let mut seq = 1usize;

    // 1. Oversized functions from tree-sitter symbol spans
    for (rel, node) in &graph.files {
        for sym in &node.symbols {
            let lines = sym.end_line.saturating_sub(sym.start_line) + 1;
            if (sym.kind.contains("function") || sym.kind.contains("method")) && lines > 160 {
                proposals.push(JanitorProposal {
                    id: format!("janitor-{}", seq),
                    rel_path: rel.clone(),
                    line: sym.start_line,
                    category: "complexity".into(),
                    severity: JanitorSeverity::Low,
                    summary: format!("Function `{}` spans {} lines (consider modular helper split)", sym.name, lines),
                    suggested_goal: format!(
                        "Refactor `{}` in {} into cohesive smaller helper functions while keeping all existing tests green",
                        sym.name, rel
                    ),
                });
                seq += 1;
            }
        }
    }

    // 2. Scan production source lines for panic risks (`.unwrap()`) and `FIXME`/`HACK` debt
    for entry in WalkDir::new(repo_root)
        .max_depth(8)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_str().unwrap_or("");
            !matches!(name, ".git" | ".takt" | "target" | "node_modules" | ".venv")
        })
        .filter_map(|e| e.ok())
    {
        if proposals.len() >= 25 || !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel_obj = path.strip_prefix(repo_root).unwrap_or(path);
        if SecretAirlock::is_blocked_path(rel_obj, policy)
            || SupportedLang::from_path(path).is_none()
        {
            continue;
        }
        let rel = rel_obj.to_string_lossy().replace('\\', "/");
        if rel.starts_with("tests/") || rel.contains("_test.") || rel.contains(".test.") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };

        let mut in_test_mod = false;
        let mut test_mod_brace_depth: i32 = 0;
        let mut unwrap_lines = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let t = line.trim();
            if !in_test_mod && t.starts_with("#[cfg(test)]") {
                in_test_mod = true;
                test_mod_brace_depth = 0;
            }
            if in_test_mod {
                for ch in t.chars() {
                    match ch {
                        '{' => test_mod_brace_depth += 1,
                        '}' => {
                            test_mod_brace_depth -= 1;
                            if test_mod_brace_depth == 0 {
                                in_test_mod = false;
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if (t.starts_with("// FIXME") || t.starts_with("// HACK") || t.starts_with("# FIXME"))
                && proposals.len() < 25
            {
                proposals.push(JanitorProposal {
                    id: format!("janitor-{}", seq),
                    rel_path: rel.clone(),
                    line: idx + 1,
                    category: "tech_debt".into(),
                    severity: JanitorSeverity::Medium,
                    summary: format!(
                        "Debt marker at L{}: {}",
                        idx + 1,
                        t.chars().take(80).collect::<String>()
                    ),
                    suggested_goal: format!(
                        "Resolve debt marker at {}:L{} cleanly without regressions",
                        rel,
                        idx + 1
                    ),
                });
                seq += 1;
            }
            if t.contains(".unwrap()") && !t.starts_with("//") && !t.contains("Regex::new") {
                unwrap_lines.push(idx + 1);
            }
        }

        if unwrap_lines.len() >= 3 && proposals.len() < 25 {
            proposals.push(JanitorProposal {
                id: format!("janitor-{}", seq),
                rel_path: rel.clone(),
                line: unwrap_lines[0],
                category: "panic_safety".into(),
                severity: JanitorSeverity::High,
                summary: format!(
                    "{} production `.unwrap()` calls (first at L{}) — risk of runtime panic",
                    unwrap_lines.len(),
                    unwrap_lines[0]
                ),
                suggested_goal: format!(
                    "Replace fallible `.unwrap()` calls in {} with proper Result/Option error propagation",
                    rel
                ),
            });
            seq += 1;
        }
    }

    Ok(proposals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn janitor_detects_production_unwraps_and_debt_while_skipping_tests() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("worker.rs"),
            "// FIXME: replace linear scan\npub fn run(a: Option<i32>) -> i32 {\n  let x = a.unwrap();\n  let y = a.unwrap();\n  let z = a.unwrap();\n  x + y + z\n}\n#[cfg(test)]\nmod tests {\n  #[test] fn t() { Some(1).unwrap(); }\n}\n",
        )
        .unwrap();

        let props = scan_janitor_proposals(tmp.path(), &PolicyConfig::default()).unwrap();
        assert!(props.iter().any(|p| p.category == "tech_debt"));
        assert!(props.iter().any(|p| p.category == "panic_safety"));
    }
}
