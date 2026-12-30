use crate::languages::SupportedLang;
use crate::parser::{SymbolInfo, extract_symbols};
use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use takt_core::PolicyConfig;
use takt_sec::SecretAirlock;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileNode {
    pub rel_path: String,
    pub language: String,
    pub byte_len: usize,
    pub symbols: Vec<SymbolInfo>,
    pub imports: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriggerKind {
    LoopAnnotation,
    TodoPlaceholder,
}

/// Code-Driven Trigger discovered directly from source code (`// @loop:` or `todo!()`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopTrigger {
    pub rel_path: String,
    pub line: usize,
    pub kind: TriggerKind,
    pub symbol: Option<String>,
    pub goal: String,
}

#[derive(Debug, Clone)]
pub struct RepoGraph {
    pub files: HashMap<String, FileNode>,
    pub total_raw_bytes: usize,
    pub index_ms: u128,
}

impl RepoGraph {
    /// Parses the repository with native tree-sitter in milliseconds, skipping ignored
    /// build directories and policy-blocked secret paths (`.env`, `*.pem`, `*.key`).
    pub fn build(repo_root: &Path, policy: &PolicyConfig) -> Result<Self> {
        let t0 = std::time::Instant::now();
        let mut files = HashMap::new();
        let mut total_raw_bytes = 0usize;

        for entry in WalkDir::new(repo_root)
            .max_depth(8)
            .into_iter()
            .filter_entry(|e| !should_skip_dir(e.file_name().to_str().unwrap_or(""), e.depth() == 0))
            .filter_map(|e| e.ok())
        {
            if files.len() >= 2000 {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let rel_path_obj = path.strip_prefix(repo_root).unwrap_or(path);
            if SecretAirlock::is_blocked_path(rel_path_obj, policy) {
                continue;
            }
            let Some(lang) = SupportedLang::from_path(path) else {
                continue;
            };
            let Ok(content) = std::fs::read_to_string(path) else {
                continue;
            };
            if content.len() > 512 * 1024 {
                continue;
            }
            total_raw_bytes += content.len();
            let rel = rel_path_obj.to_string_lossy().replace('\\', "/");
            let symbols = extract_symbols(path, &content);
            let imports = extract_import_tokens(&content);
            files.insert(
                rel.clone(),
                FileNode {
                    rel_path: rel,
                    language: lang.label().to_string(),
                    byte_len: content.len(),
                    symbols,
                    imports,
                },
            );
        }

        Ok(Self {
            files,
            total_raw_bytes,
            index_ms: t0.elapsed().as_millis(),
        })
    }

    /// Computes Hop-1 / Hop-2 neighbor files ranked by semantic dependency proximity
    /// (shared imports, referenced symbol names, and directory locality).
    pub fn ego_neighbors(&self, target_rel: &str, target_content: &str) -> Vec<(&FileNode, usize)> {
        let norm_target = target_rel.replace('\\', "/");
        let target_dir = norm_target.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let target_words: HashSet<&str> = target_content
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|w| w.len() >= 3)
            .collect();
        let target_stem = {
            let p = Path::new(&norm_target);
            if p.file_name().and_then(|s| s.to_str()) == Some("mod.rs") {
                p.parent()
                    .and_then(|pp| pp.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
            } else {
                p.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
            }
        };

        let mut scored: Vec<(&FileNode, usize)> = Vec::new();
        for (rel, node) in &self.files {
            if rel == &norm_target || node.symbols.is_empty() {
                continue;
            }
            let mut score = 0usize;

            // Direct reference from target -> neighbor symbol
            for sym in &node.symbols {
                if sym.name.len() >= 3 && target_words.contains(sym.name.as_str()) {
                    score += 10;
                }
            }
            // Reverse reference: neighbor imports target stem
            if !target_stem.is_empty()
                && node
                    .imports
                    .iter()
                    .any(|imp| imp.contains(target_stem))
            {
                score += 8;
            }
            // Same directory locality bonus
            let node_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if !target_dir.is_empty() && node_dir == target_dir {
                score += 3;
            }
            // Baseline so small repos still show public APIs
            score += 1;

            scored.push((node, score));
        }

        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.rel_path.cmp(&b.0.rel_path)));
        scored
    }

    /// AST-accurate repository scan for code-driven loop triggers using native tree-sitter:
    /// - `// @loop: <invariant>` / `# @loop: <invariant>` strictly inside real comment AST nodes
    ///   (never false-positives on string literals or doc comments `///` / `//!`)
    /// - `todo!()` / `unimplemented!()` strictly inside real Rust `macro_invocation` AST nodes,
    ///   or `NotImplementedError` / `throw new Error("TODO")` in real statement AST nodes.
    pub fn scan_triggers(repo_root: &Path, policy: &PolicyConfig) -> Result<Vec<LoopTrigger>> {
        static LOOP_RE: OnceLock<Regex> = OnceLock::new();
        let loop_re = LOOP_RE
            .get_or_init(|| Regex::new(r"(?i)^(?://|#)\s*@loop\s*:\s*(.+)$").unwrap());

        let mut triggers = Vec::new();
        let mut scanned_files = 0usize;
        for entry in WalkDir::new(repo_root)
            .max_depth(8)
            .into_iter()
            .filter_entry(|e| !should_skip_dir(e.file_name().to_str().unwrap_or(""), e.depth() == 0))
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            scanned_files += 1;
            if scanned_files > 2000 {
                break;
            }
            let path = entry.path();
            let rel_obj = path.strip_prefix(repo_root).unwrap_or(path);
            if SecretAirlock::is_blocked_path(rel_obj, policy) {
                continue;
            }
            let Some(lang) = SupportedLang::from_path(path) else {
                continue;
            };
            let Ok(content) = std::fs::read_to_string(path) else {
                continue;
            };
            if content.len() > 512 * 1024 {
                continue;
            }
            let rel = rel_obj.to_string_lossy().replace('\\', "/");
            let syms = extract_symbols(path, &content);

            let mut parser = tree_sitter::Parser::new();
            if parser.set_language(&lang.ts_language()).is_err() {
                continue;
            }
            let Some(tree) = parser.parse(&content, None) else {
                continue;
            };

            collect_ast_triggers(
                tree.root_node(),
                content.as_bytes(),
                &rel,
                &syms,
                loop_re,
                &mut triggers,
            );
        }
        Ok(triggers)
    }
}

fn collect_ast_triggers(
    node: tree_sitter::Node<'_>,
    bytes: &[u8],
    rel: &str,
    syms: &[SymbolInfo],
    loop_re: &Regex,
    out: &mut Vec<LoopTrigger>,
) {
    let kind = node.kind();
    let line_no = node.start_position().row + 1;

    if kind == "line_comment" || kind == "comment" {
        if let Ok(text) = node.utf8_text(bytes) {
            let trimmed = text.trim();
            // Skip Rust doc comments (`///` and `//!`) to avoid matching documentation examples
            if !trimmed.starts_with("///") && !trimmed.starts_with("//!") {
                if let Some(caps) = loop_re.captures(trimmed) {
                    let goal = caps[1].trim().to_string();
                    if !goal.is_empty() {
                        let enclosing = find_enclosing_symbol(syms, line_no);
                        out.push(LoopTrigger {
                            rel_path: rel.to_string(),
                            line: line_no,
                            kind: TriggerKind::LoopAnnotation,
                            symbol: enclosing,
                            goal,
                        });
                    }
                }
            }
        }
        return;
    }

    if kind == "macro_invocation" {
        if let Ok(text) = node.utf8_text(bytes) {
            let t = text.trim();
            if t.starts_with("todo!") || t.starts_with("unimplemented!") {
                let enclosing = find_enclosing_symbol(syms, line_no);
                let sym_label = enclosing
                    .clone()
                    .unwrap_or_else(|| format!("line {}", line_no));
                out.push(LoopTrigger {
                    rel_path: rel.to_string(),
                    line: line_no,
                    kind: TriggerKind::TodoPlaceholder,
                    symbol: enclosing,
                    goal: format!(
                        "Implement `{}` to satisfy its type signature and unit tests (remove placeholder)",
                        sym_label
                    ),
                });
                return;
            }
        }
    } else if kind == "raise_statement" || kind == "throw_statement" {
        if let Ok(text) = node.utf8_text(bytes) {
            if text.contains("NotImplementedError") || text.contains("Error(\"TODO") || text.contains("Error('TODO") {
                let enclosing = find_enclosing_symbol(syms, line_no);
                let sym_label = enclosing
                    .clone()
                    .unwrap_or_else(|| format!("line {}", line_no));
                out.push(LoopTrigger {
                    rel_path: rel.to_string(),
                    line: line_no,
                    kind: TriggerKind::TodoPlaceholder,
                    symbol: enclosing,
                    goal: format!("Implement `{}` (replace TODO placeholder)", sym_label),
                });
                return;
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_ast_triggers(child, bytes, rel, syms, loop_re, out);
    }
}

fn find_enclosing_symbol(syms: &[SymbolInfo], line_no: usize) -> Option<String> {
    syms.iter()
        .filter(|s| line_no >= s.start_line && line_no <= s.end_line)
        .min_by_key(|s| s.end_line.saturating_sub(s.start_line))
        .map(|s| s.name.clone())
}

fn should_skip_dir(name: &str, is_root: bool) -> bool {
    if is_root {
        return false;
    }
    matches!(
        name,
        ".git" | ".takt" | "target" | "node_modules" | ".venv" | "venv" | "__pycache__" | "dist" | "build" | ".next"
    )
}

fn extract_import_tokens(content: &str) -> Vec<String> {
    content
        .lines()
        .take(80)
        .filter(|l| {
            let t = l.trim();
            t.starts_with("use ")
                || t.starts_with("import ")
                || t.starts_with("from ")
                || t.starts_with("mod ")
                || t.contains("require(")
        })
        .map(|l| l.trim().to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ego_graph_and_detects_loop_and_todo_triggers() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();

        std::fs::write(
            src.join("math.rs"),
            "pub struct Matrix { pub n: usize }\npub fn determinant(m: &Matrix) -> i64 { 0 }\n",
        )
        .unwrap();
        std::fs::write(
            src.join("solver.rs"),
            "// @loop: p99 under 2ms, zero heap allocations\npub fn solve(m: &Matrix) -> i64 {\n    let _ = determinant(m);\n    todo!()\n}\n",
        )
        .unwrap();

        let pol = PolicyConfig::default();
        let graph = RepoGraph::build(tmp.path(), &pol).unwrap();
        assert_eq!(graph.files.len(), 2);

        let solver_code = std::fs::read_to_string(src.join("solver.rs")).unwrap();
        let neighbors = graph.ego_neighbors("src/solver.rs", &solver_code);
        assert_eq!(neighbors.len(), 1);
        assert_eq!(neighbors[0].0.rel_path, "src/math.rs");
        assert!(neighbors[0].1 >= 20);

        let triggers = RepoGraph::scan_triggers(tmp.path(), &pol).unwrap();
        assert_eq!(triggers.len(), 2);
        assert!(triggers.iter().any(|t| t.kind == TriggerKind::LoopAnnotation && t.goal.contains("2ms")));
        assert!(triggers.iter().any(|t| t.kind == TriggerKind::TodoPlaceholder && t.symbol.as_deref() == Some("solve")));
    }
}
