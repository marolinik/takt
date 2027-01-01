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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileNode {
    pub rel_path: String,
    pub language: String,
    pub byte_len: usize,
    #[serde(default)]
    pub content_hash: String,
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
    pub forward_deps: HashMap<String, Vec<String>>,
    pub reverse_deps: HashMap<String, Vec<String>>,
    pub total_raw_bytes: usize,
    pub index_ms: u128,
}

impl RepoGraph {
    /// Constructs a `RepoGraph` from pre-parsed nodes (used by `sync_incremental_graph`)
    /// and precomputes forward & reverse dependency adjacency lists.
    pub fn from_nodes(
        files: HashMap<String, FileNode>,
        total_raw_bytes: usize,
        index_ms: u128,
    ) -> Self {
        let (forward_deps, reverse_deps) = build_dependency_adjacency(&files);
        Self {
            files,
            forward_deps,
            reverse_deps,
            total_raw_bytes,
            index_ms,
        }
    }

    /// Parses the repository with native tree-sitter + SQL schema extractor in milliseconds,
    /// respecting `.gitignore`, with NO 2,000-file cap, skipping policy-blocked secret paths.
    pub fn build(repo_root: &Path, policy: &PolicyConfig) -> Result<Self> {
        let t0 = std::time::Instant::now();
        let mut files = HashMap::new();
        let mut total_raw_bytes = 0usize;

        let walker = ignore::WalkBuilder::new(repo_root)
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_some_and(|ft| ft.is_dir()) {
                    return !should_skip_dir(e.file_name().to_str().unwrap_or(""), false);
                }
                true
            })
            .build();

        for entry in walker.flatten() {
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path();
            let rel_path_obj = path.strip_prefix(repo_root).unwrap_or(path);
            if SecretAirlock::is_blocked_path(rel_path_obj, policy) {
                continue;
            }
            let lang_opt = SupportedLang::from_path(path);
            let is_sql = lang_opt.is_none() && is_sql_path(path);
            if lang_opt.is_none() && !is_sql {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(path) else {
                continue;
            };
            if content.len() > 2 * 1024 * 1024 {
                continue;
            }
            total_raw_bytes += content.len();
            let rel = rel_path_obj.to_string_lossy().replace('\\', "/");
            let content_hash = blake3::hash(content.as_bytes()).to_hex().to_string();
            let (language, symbols, imports) = if let Some(lang) = lang_opt {
                (
                    lang.label().to_string(),
                    extract_symbols(path, &content),
                    extract_import_tokens(&content),
                )
            } else {
                let (syms, refs) = extract_sql_symbols_and_refs(&content);
                ("sql".to_string(), syms, refs)
            };
            files.insert(
                rel.clone(),
                FileNode {
                    rel_path: rel,
                    language,
                    byte_len: content.len(),
                    content_hash,
                    symbols,
                    imports,
                },
            );
        }

        Ok(Self::from_nodes(
            files,
            total_raw_bytes,
            t0.elapsed().as_millis(),
        ))
    }

    /// Computes the transitive impact cone (forward + reverse dependents up to `max_hops`)
    /// starting from `seed_files`. Used for fail-fast guard ordering & sound Merkle closures.
    pub fn impact_cone(&self, seed_files: &[String], max_hops: usize) -> HashSet<String> {
        let mut visited: HashSet<String> = HashSet::new();
        let mut frontier: Vec<String> = Vec::new();
        for s in seed_files {
            let norm = s.replace('\\', "/");
            if visited.insert(norm.clone()) {
                frontier.push(norm);
            }
        }
        for _ in 0..max_hops {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for cur in frontier {
                if let Some(revs) = self.reverse_deps.get(&cur) {
                    for r in revs {
                        if visited.insert(r.clone()) {
                            next.push(r.clone());
                        }
                    }
                }
                if let Some(fwds) = self.forward_deps.get(&cur) {
                    for f in fwds {
                        if visited.insert(f.clone()) {
                            next.push(f.clone());
                        }
                    }
                }
            }
            frontier = next;
        }
        visited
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
                p.file_stem().and_then(|s| s.to_str()).unwrap_or("")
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
            if !target_stem.is_empty() && node.imports.iter().any(|imp| imp.contains(target_stem)) {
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
        let loop_re =
            LOOP_RE.get_or_init(|| Regex::new(r"(?i)^(?://|#)\s*@loop\s*:\s*(.+)$").unwrap());

        let mut triggers = Vec::new();
        let walker = ignore::WalkBuilder::new(repo_root)
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if e.file_type().is_some_and(|ft| ft.is_dir()) {
                    return !should_skip_dir(e.file_name().to_str().unwrap_or(""), false);
                }
                true
            })
            .build();
        for entry in walker.flatten() {
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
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
            if content.len() > 2 * 1024 * 1024 {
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
            if !trimmed.starts_with("///")
                && !trimmed.starts_with("//!")
                && let Some(caps) = loop_re.captures(trimmed)
            {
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
    } else if (kind == "raise_statement" || kind == "throw_statement")
        && let Ok(text) = node.utf8_text(bytes)
        && (text.contains("NotImplementedError")
            || text.contains("Error(\"TODO")
            || text.contains("Error('TODO"))
    {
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

pub(crate) fn should_skip_dir(name: &str, is_root: bool) -> bool {
    if is_root {
        return false;
    }
    matches!(
        name,
        ".git"
            | ".takt"
            | "target"
            | "node_modules"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "dist"
            | "build"
            | ".next"
            | ".wt"
    )
}

pub(crate) fn is_sql_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sql"))
}

/// Extracts SQL tables, views, indexes, and foreign-key table references for schema-aware impact cones.
pub(crate) fn extract_sql_symbols_and_refs(content: &str) -> (Vec<SymbolInfo>, Vec<String>) {
    static DDL_RE: OnceLock<Regex> = OnceLock::new();
    static REF_RE: OnceLock<Regex> = OnceLock::new();
    let ddl_re = DDL_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:CREATE|ALTER)\s+(?:TEMP(?:ORARY)?\s+)?(?:VIRTUAL\s+)?(TABLE|VIEW|INDEX|TRIGGER)\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:["`]?[a-zA-Z0-9_]+["`]?\.)?["`]?([a-zA-Z_][a-zA-Z0-9_]*)["`]?"#,
        )
        .unwrap()
    });
    let ref_re = REF_RE.get_or_init(|| {
        Regex::new(r#"(?i)\bREFERENCES\s+["`]?([a-zA-Z_][a-zA-Z0-9_]*)["`]?"#).unwrap()
    });

    let mut symbols = Vec::new();
    let mut refs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let ln = idx + 1;
        if let Some(c) = ddl_re.captures(line) {
            let kind = c[1].to_ascii_lowercase();
            let name = c[2].to_string();
            symbols.push(SymbolInfo {
                name,
                kind: format!("sql_{kind}"),
                signature: line.trim().chars().take(120).collect(),
                start_line: ln,
                end_line: ln,
            });
        }
        for c in ref_re.captures_iter(line) {
            refs.push(format!("REFERENCES {}", &c[1]));
        }
    }
    (symbols, refs)
}

pub(crate) fn extract_import_tokens(content: &str) -> Vec<String> {
    content
        .lines()
        .take(120)
        .filter(|l| {
            let t = l.trim();
            t.starts_with("use ")
                || t.starts_with("import ")
                || t.starts_with("from ")
                || t.starts_with("mod ")
                || t.starts_with("export ") && t.contains(" from ")
                || t.contains("require(")
        })
        .map(|l| l.trim().to_string())
        .collect()
}

/// Builds fast O(V + E) forward & reverse file-level dependency adjacency lists using stem
/// lookup tables (handles 5,000+ files in a few milliseconds without quadratic blowup).
fn build_dependency_adjacency(
    files: &HashMap<String, FileNode>,
) -> (HashMap<String, Vec<String>>, HashMap<String, Vec<String>>) {
    let mut stem_to_files: HashMap<String, Vec<String>> = HashMap::new();
    for rel in files.keys() {
        let p = Path::new(rel);
        let stem = if p.file_name().and_then(|s| s.to_str()) == Some("mod.rs")
            || p.file_name().and_then(|s| s.to_str()) == Some("__init__.py")
            || p.file_name().and_then(|s| s.to_str()) == Some("index.ts")
            || p.file_name().and_then(|s| s.to_str()) == Some("index.js")
        {
            p.parent()
                .and_then(|pp| pp.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("")
        } else {
            p.file_stem().and_then(|s| s.to_str()).unwrap_or("")
        };
        if stem.len() >= 2 {
            stem_to_files
                .entry(stem.to_ascii_lowercase())
                .or_default()
                .push(rel.clone());
        }
    }

    let mut forward: HashMap<String, Vec<String>> = HashMap::new();
    let mut reverse: HashMap<String, Vec<String>> = HashMap::new();

    for (rel, node) in files {
        let mut targets: HashSet<String> = HashSet::new();
        let node_dir = Path::new(rel).parent().unwrap_or_else(|| Path::new(""));

        for imp in &node.imports {
            // 1. Resolve explicit relative imports (`./foo`, `../core/auth`) first with exact path precision!
            if let Some(quoted) = extract_quoted_module(imp)
                && (quoted.starts_with("./") || quoted.starts_with("../"))
            {
                let norm = normalize_rel_import(node_dir, quoted);
                for ext in [
                    "",
                    ".ts",
                    ".tsx",
                    ".js",
                    ".mjs",
                    ".py",
                    ".rs",
                    "/index.ts",
                    "/index.js",
                    "/mod.rs",
                ] {
                    let cand = format!("{norm}{ext}");
                    if files.contains_key(&cand) && &cand != rel {
                        targets.insert(cand);
                    }
                }
                continue;
            }
            // 2. Fallback token matching against unique/small stem buckets (avoid generic names like `utils` exploding)
            for tok in imp
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| t.len() >= 3)
            {
                let low = tok.to_ascii_lowercase();
                if matches!(
                    low.as_str(),
                    "use"
                        | "std"
                        | "crate"
                        | "super"
                        | "self"
                        | "import"
                        | "from"
                        | "export"
                        | "require"
                        | "pub"
                        | "mod"
                        | "default"
                        | "async"
                        | "const"
                        | "let"
                        | "type"
                ) {
                    continue;
                }
                if let Some(cands) = stem_to_files.get(&low)
                    && cands.len() <= 8
                {
                    for c in cands {
                        if c != rel {
                            targets.insert(c.clone());
                        }
                    }
                }
            }
        }

        if !targets.is_empty() {
            let mut list: Vec<String> = targets.into_iter().collect();
            list.sort();
            for tgt in &list {
                reverse.entry(tgt.clone()).or_default().push(rel.clone());
            }
            forward.insert(rel.clone(), list);
        }
    }
    for v in reverse.values_mut() {
        v.sort();
        v.dedup();
    }
    (forward, reverse)
}

fn extract_quoted_module(imp: &str) -> Option<&str> {
    for quote in ['\'', '"'] {
        if let Some(start) = imp.find(quote)
            && let Some(end) = imp[start + 1..].find(quote)
        {
            return Some(&imp[start + 1..start + 1 + end]);
        }
    }
    None
}

fn normalize_rel_import(base_dir: &Path, spec: &str) -> String {
    let mut parts: Vec<String> = base_dir
        .to_string_lossy()
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    for seg in spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_string()),
        }
    }
    parts.join("/")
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
        assert!(
            triggers
                .iter()
                .any(|t| t.kind == TriggerKind::LoopAnnotation && t.goal.contains("2ms"))
        );
        assert!(triggers.iter().any(
            |t| t.kind == TriggerKind::TodoPlaceholder && t.symbol.as_deref() == Some("solve")
        ));
    }
}
